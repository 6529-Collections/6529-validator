//! CHAIN-SPEC section 5's vectors (`vectors.json` section "5": the work
//! tables, TDH_DAILY_APPLY, the reductions, the rating scan and the caps),
//! as chain-tx pins the spec's vectors in
//! `vectors/spec/chain-spec-vectors.json`.

use chain_exec::daily::{self, ApplyContext, ApplyRule, TdhDailyApply};
use chain_exec::ratings::{cap, lists, scan, RatingKey};
use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{self, Meta, Principal, RaterBudget, RatingReduce, RatingScan};
use chain_exec::{bindings, tdh, work, ExecError};
use chain_state::state::{StateView, StateWrite};
use chain_state::{keys, State};
use chain_tx::hash::B32;
use chain_tx::ops::code;

use serde_json::Value as Json;

mod common;

fn section_5() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    all["5"].clone()
}

fn op_code(hex: &str) -> u16 {
    u16::from_str_radix(hex.trim_start_matches("0x"), 16).unwrap()
}

/// Rule version 6's IDENTITY_JOIN, IDENTITY_REMOVE, DELEGATION_SET and
/// DELEGATION_REVOKE (P61 1.14): their extras are 5.4's, which the pinned
/// section 5 predates; their opWork is rule version 6's table's alone
/// (`PriceTable::W1`), so rule set L has none.
const ROW6_OPS: [u16; 4] = [code::IDENTITY_JOIN, code::IDENTITY_REMOVE, code::DELEGATION_SET, code::DELEGATION_REVOKE];

#[test]
fn op_work_per_operation() {
    let v = section_5()["opWork"].clone();
    let table = v.as_object().unwrap();
    assert_eq!(table.len(), 21, "19 and the two award operations (1.13)");
    for (hex, ru) in table {
        let c = op_code(hex);
        assert_eq!(work::base_op_work_in(c, &chain_tx::rules::Rules::with_later_ops([0; 32])), ru.as_u64(), "{hex}");
    }
    assert_eq!(
        work::base_op_work_in(code::IDENTITY_KEEP, &chain_tx::rules::Rules::with_later_ops([0; 32])),
        Some(10_300)
    );
    assert_eq!(
        work::base_op_work_in(code::IDENTITY_LEAVE, &chain_tx::rules::Rules::with_later_ops([0; 32])),
        Some(20_000)
    );
    // Nothing else has an opWork: every code below 0x1000 the spec
    // doesn't list is None, rule version 6's four included (P61 1.14,
    // priced in rule version 6's table alone), but rule version 7's (P61
    // 5.4's W2 rows, `tests/spec_decisions.rs`), the pTDH row's (P65
    // section 12, the prices lane's), rule version 10's identity extras,
    // the profile statements' (D192, `work::statements_op_work`) and the
    // identity merges' (P61, rule version 10, `work::merges_op_work`),
    // escrow's five and the fee sponsors' two (P61 "Escrow: rule version 11",
    // "Fee sponsors: rule version 11"), rule version 13's, delayed large
    // payments' PAYMENT_HOLD (rule version 17, `holds`), submission edits'
    // SUBMISSION_EDIT (rule version 17, `tests/spec_decisions.rs`),
    // messaging devices' two (rule version 18, proposed; chain-tx's
    // `tests/mls_devices_vectors.rs`), private groups' six (rule version
    // 18; chain-tx's `tests/private_groups_vectors.rs`), the decision
    // export's DECISION_EXPORT_SET (rule version 18, `decisions_export`),
    // the delivery jobs' four, DECISION_EXPORT to DELIVERY_JOB_SETTLE
    // (P61 1.31, rule version 18, `delivery`), contract wallets'
    // APPROVAL_PROVE (rule version 18, `approvals`), and curation's four, which the pinned
    // vectors predate.
    let later = |c: u16| {
        chain_tx::waves::ops().any(|w| w == c)
            || chain_tx::ptdh::OPS.contains(&c)
            || chain_tx::identity_extras::OPS.contains(&c)
            || chain_tx::statements::OPS.contains(&c)
            || chain_tx::merges::OPS.contains(&c)
            || chain_tx::escrow::OPS.contains(&c)
            || chain_tx::sponsor::OPS.contains(&c)
            || chain_tx::eth_input::OPS.contains(&c)
            || chain_tx::holds::OPS.iter().any(|(o, _)| *o == c)
            || chain_tx::submission_edit::OPS.contains(&c)
            || chain_tx::mls_devices::OPS.contains(&c)
            || chain_tx::private_groups::OPS.contains(&c)
            || chain_tx::decisions_export::OPS.contains(&c)
            || chain_tx::delivery::OPS.contains(&c)
            || c == chain_tx::approvals::APPROVAL_PROVE
            || chain_tx::curation::OPS.contains(&c)
            || chain_tx::wallet_delegates::OPS.contains(&c)
    };
    // The pinned table predates CURATION_POST_SET. Its price exists independently of activation.
    assert_eq!(code::CURATION_POST_SET, 0x0509);
    assert!(!table.contains_key("0x0509"));
    assert!(!later(code::CURATION_POST_SET));
    for c in (0..0x1000u16).filter(|c| !later(*c)) {
        let priced = table.contains_key(&format!("0x{c:04X}"));
        let work = work::base_op_work_in(c, &chain_tx::rules::Rules::with_later_ops([0; 32]));
        if c == code::CURATION_POST_SET {
            assert_eq!(work, Some(50_800));
        } else {
            assert_eq!(work.is_some(), priced, "0x{c:04x}");
        }
    }
}

#[test]
fn op_work_extras() {
    let v = section_5();
    let table = v["opWorkExtra"].as_object().unwrap();
    assert_eq!(table.len(), 14, "12 and the two award operations (1.13)");
    for (code, text) in table {
        let extra = work::op_work_extra(op_code(code)).unwrap_or_else(|| panic!("{code} has no extra"));
        assert_eq!(text.as_str().unwrap(), extra, "{code}");
    }
    // Rule version 10's IDENTITY_EXIT takes IDENTITY_REMOVE's extra; the
    // pinned section 5 predates both.
    let later = |c: &u16| ROW6_OPS.contains(c) || chain_tx::identity_extras::OPS.contains(c);
    for c in (0..0x1000u16).filter(|c| !later(c)) {
        assert_eq!(work::op_work_extra(c).is_some(), table.contains_key(&format!("0x{c:04X}")), "0x{c:04x}");
    }
}

#[test]
fn sig_work_per_key_type() {
    let v = section_5()["sigWork"].clone();
    let table = v.as_object().unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(work::sig_work(1), table["secp256k1"].as_u64());
    assert_eq!(work::sig_work(2), table["ed25519"].as_u64());
    // A contract wallet's entry (rule version 18, `approvals`) is priced
    // whatever the rule set: step 5 refuses key type 3 below rule version 18
    // (chain-tx's `approvals::tests::the_rows_that_list_key_type_3`).
    assert_eq!(work::sig_work(3), Some(chain_tx::approvals::SIG_WORK));
    // A group's epoch key, key type 4 (P61 "Private groups"), is an Ed25519
    // key and is priced as one, 20,000 (the draft rules lines 237 and
    // 42595-42596). The spec assigns key types 1 to 6
    // alone, keeps 7 reserved, and refuses any key type but those its rule
    // set opens at header row 3, 0x0204 (the draft rules lines 55631-55633
    // and 549), so key type 7 has no price.
    assert_eq!(work::sig_work(4), table["ed25519"].as_u64());
    assert_eq!(work::sig_work(7), None);
}

fn b32(v: &Json) -> chain_tx::hash::B32 {
    chain_tx::hash::unhex32(v.as_str().unwrap()).unwrap()
}

fn header(h: &Json) -> TdhDailyApply {
    let n = |k: &str| h[k].as_u64().unwrap();
    TdhDailyApply {
        cycle_day: n("cycleDay") as u32,
        boundary: n("boundary"),
        tdh_rule_id: b32(&h["tdhRuleId"]),
        cutoff_number: n("cutoffNumber"),
        cutoff_hash: b32(&h["cutoffHash"]),
        cutoff_timestamp: n("cutoffTimestamp"),
        wallet_root: b32(&h["walletRoot"]),
        wallet_count: n("walletCount") as u32,
        identity_count: n("identityCount") as u32,
        total_tdh: n("totalTDH"),
        token_root: b32(&h["tokenRoot"]),
        token_count: n("tokenCount") as u32,
        changes_root: b32(&h["changesRoot"]),
        changes_count: n("changesCount") as u32,
        pairs_root: b32(&h["pairsRoot"]),
        pairs_count: n("pairsCount") as u32,
        actors_root: b32(&h["actorsRoot"]),
        actors_count: n("actorsCount") as u32,
    }
}

/// 02:00 UTC: rule version 1's tdhApplyFromMs.
const APPLY_FROM_MS: u64 = 7_200_000;

#[test]
fn tdh_daily_apply() {
    let v = section_5();
    let t = &v["tdhDailyApply"];
    let h = header(&t["header"]);
    let item = chain_tx::hash::unhex(t["systemItem"].as_str().unwrap()).unwrap();
    assert_eq!(h.system_item(), item);
    assert_eq!(TdhDailyApply::decode_item(&item), Ok(h));
    // The vectors' NETWORK_ID is chain 2's, DAILY_NETWORK_ID too.
    let root = h.daily_cycle_root();
    assert_eq!(root, b32(&t["cycleRoot"]));
    let mut acc = daily::export_acc();
    acc.push(root);
    assert_eq!(acc.root(), b32(&t["tdhExportAccAfter"]));
    assert_eq!(h.earliest_ms(APPLY_FROM_MS), t["earliestBlockTimeMs"].as_u64().unwrap());
    // The first day's change, pair and actor lists are empty.
    assert_eq!((h.changes_root, h.changes_count), (tdh::changes_root(&[]), 0));
    assert_eq!((h.pairs_root, h.pairs_count), (tdh::pairs_root(&[]), 0));
    assert_eq!((h.actors_root, h.actors_count), (tdh::actors_root(&[]), 0));
}

#[test]
fn the_days_pair_and_actor_lists() {
    // CHAIN-SPEC 5.3: the pair and actor lists byte by byte, an actor of 18
    // registrations among them, the change list that holds the day's
    // actors, and the item that carries their roots.
    let v = section_5();
    let l = &v["splitRule"]["lists"];
    let addr = |j: &Json| -> [u8; 20] { bytes(j).try_into().unwrap() };
    let addrs = |j: &Json| -> Vec<[u8; 20]> { j.as_array().unwrap().iter().map(addr).collect() };
    let mut pairs = Vec::new();
    for p in l["pairs"].as_array().unwrap() {
        let (lo, hi) = (addr(&p["lo"]), addr(&p["hi"]));
        assert_eq!(tdh::pair(&hi, &lo), (lo, hi));
        assert_eq!(tdh::pair_leaf(&lo, &hi), b32(&p["leaf"]));
        pairs.push((lo, hi));
    }
    let mut actors = Vec::new();
    for a in l["actors"].as_array().unwrap() {
        let (to, from) = (addrs(&a["registeredTo"]), addrs(&a["revokedFrom"]));
        assert_eq!(tdh::address_list_ce(&to), bytes(&a["registeredToCe"]));
        assert_eq!(tdh::address_list_ce(&from), bytes(&a["revokedFromCe"]));
        let actor = tdh::Actor {
            wallet: addr(&a["address"]),
            registrations: a["registrations"].as_u64().unwrap() as u32,
            registered_to: to,
            revoked_from: from,
        };
        assert_eq!(actor.hash(), b32(&a["leaf"]));
        actors.push(actor);
    }
    // 18 registrations: the lowest 16 stay, and the count says 18.
    let big = &actors[0];
    assert_eq!((big.registrations, big.registered_to.len()), (18, 16));
    let mut eighteen = big.registered_to.clone();
    eighteen.extend([[0x90; 20], [0x91; 20], big.registered_to[5]]);
    eighteen.reverse();
    let again = tdh::Actor::new(big.wallet, &eighteen, &big.revoked_from);
    assert_eq!(again, *big, "Actor::new keeps the lowest 16 of 18 distinct wallets, a repeat counted once");
    let roots = &l["roots"];
    assert_eq!(tdh::pairs_root(&pairs), b32(&roots["pairsRoot"]));
    assert_eq!(tdh::actors_root(&actors), b32(&roots["actorsRoot"]));
    let changes = addrs(&l["changes"]);
    assert_eq!(tdh::changes_root(&changes), b32(&roots["changesRoot"]));
    for a in &actors {
        assert!(changes.contains(&a.wallet), "every actor is a change");
    }
    assert_eq!(tdh::pairs_root(&[]), b32(&l["emptyRoots"]["pairs"]));
    assert_eq!(tdh::actors_root(&[]), b32(&l["emptyRoots"]["actors"]));
    let h = header(&l["header"]);
    assert_eq!(
        (h.pairs_root, h.pairs_count, h.actors_root, h.actors_count),
        (tdh::pairs_root(&pairs), pairs.len() as u32, tdh::actors_root(&actors), actors.len() as u32)
    );
    let item = bytes(&l["systemItem"]);
    assert_eq!(h.system_item(), item);
    assert_eq!(TdhDailyApply::decode_item(&item), Ok(h));
}

#[test]
fn tdh_apply_rules() {
    let v = section_5();
    let cases = v["tdhApplyRules"].as_array().unwrap();
    // draft A: a block's items and its code; the fifth case, two items in
    // one block, each of which alone would apply. draft B adds a first day
    // other than the activation day and the current day again.
    assert_eq!(cases.len(), 7);
    // The vectors' activation day is the first case's day.
    let activation = cases[0]["cycleDays"][0].as_u64().unwrap() as u32;
    for c in cases {
        let items: Vec<TdhDailyApply> = c["cycleDays"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| TdhDailyApply { cycle_day: d.as_u64().unwrap() as u32, ..TdhDailyApply::default() })
            .collect();
        let (current, time) = (c["tdhCycleCurrent"].as_u64().unwrap() as u32, c["blockTimeMs"].as_u64().unwrap());
        let code = match daily::check_block(&items, current, activation, time, APPLY_FROM_MS) {
            Ok(()) => 0,
            Err(r) => r.code,
        };
        assert_eq!(format!("0x{code:04X}"), c["code"].as_str().unwrap(), "{}", c["name"]);
        // A one-item block's code is its item's broken rules.
        if let [item] = &items[..] {
            let broken = item.broken_rules(current, activation, time, APPLY_FROM_MS);
            assert_eq!(broken.is_empty(), code == 0, "{}", c["name"]);
            let too_early = broken.contains(&ApplyRule::TooEarly);
            assert_eq!(too_early, time < item.earliest_ms(APPLY_FROM_MS), "{}", c["name"]);
        }
    }
}

/// The reference's ids: `keccak256("P61 execution vector " + label)`.
fn id(label: &str) -> B32 {
    chain_tx::hash::keccak256(format!("P61 execution vector {label}").as_bytes())
}

fn bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

/// Rates as the reference's `add_rating` does: at height 1, no grant.
fn add_rating(s: &mut State, rater: &B32, matter: u8, target: &B32, category: &B32, value: i64) {
    let k = RatingKey { rater: *rater, matter, target_kind: 1, target: *target, category: *category };
    lists::set(s, &k, value, 1, &[0; 32]).unwrap();
}

fn scan_json(s: &State) -> Json {
    let sc = typed::get::<RatingScan, _>(s, &keys::rating_scan()).unwrap();
    serde_json::json!({
        "raters1": sc.raters1, "raters2": sc.raters2, "scanDay": sc.scan_day,
        "scanMatter": sc.scan_matter, "scanNext": sc.scan_next, "finishedDay": sc.finished_day,
    })
}

fn reduce_json(s: &State) -> Json {
    if !chain_state::records::exists(s, &keys::rating_reduce()).unwrap() {
        return Json::Null;
    }
    let r = typed::get::<RatingReduce, _>(s, &keys::rating_reduce()).unwrap();
    serde_json::json!({
        "rater": chain_tx::hash::hex(&r.rater), "matter": r.matter, "next": r.next, "num": r.num, "den": r.den,
    })
}

fn fixed_caps(caps: Vec<(B32, u128)>) -> impl FnMut(&dyn StateView, &B32) -> Result<u128, ExecError> {
    move |_, r| Ok(caps.iter().find(|(k, _)| k == r).map_or(0, |(_, c)| *c))
}

#[test]
fn reductions() {
    let v = section_5();
    let cases = v["reductions"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let (value, num, den) = (c["value"].as_i64().unwrap(), c["num"].as_u64().unwrap(), c["den"].as_u64().unwrap());
        assert_eq!(lists::reduce_value(value, num, den), Ok(c["reduced"].as_i64().unwrap()), "{c}");
    }
}

#[test]
fn rating_scan_block_by_block() {
    let rs = section_5()["ratingScan"].clone();
    let rater = |n: &str| b32(&rs["raters"][n]);
    let (a, b, c, d) = (rater("A"), rater("B"), rater("C"), rater("D"));
    assert_eq!((a, b, c, d), (id("rater A"), id("rater B"), id("rater C"), id("rater D")));
    let log = rs["log"].as_array().unwrap();

    // The starting records, and the same records written by RATING_SET's
    // list code.
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(s.roots().0, b32(&log[0]["appStateRoot"]));
    let mut mine = State::new();
    let cat = id("category");
    let t: Vec<B32> = (0..4).map(|i| id(&format!("target {i}"))).collect();
    add_rating(&mut mine, &a, 1, &t[0], &cat, 500);
    add_rating(&mut mine, &a, 1, &t[1], &cat, -300);
    add_rating(&mut mine, &a, 1, &t[2], &cat, 200);
    add_rating(&mut mine, &b, 1, &t[0], &cat, 100);
    add_rating(&mut mine, &c, 1, &t[3], &cat, 50);
    add_rating(&mut mine, &d, 2, &t[1], &[0; 32], 40);
    // CHAIN-SPEC 5.6: the binding step has finished the day.
    let day = log[1]["scan"]["scanDay"].as_u64().unwrap() as u32;
    typed::put(&mut mine, &keys::binding_scan(), &typed::BindingScan { finished_day: day, ..Default::default() })
        .unwrap();
    assert_eq!(mine.roots(), s.roots(), "RATING_SET's lists write the reference's records");

    let caps = |n: &str| u128::from(rs["caps"][n].as_u64().unwrap());
    let mut cap_of = fixed_caps(vec![(a, caps("A")), (b, caps("B")), (c, caps("C")), (d, caps("D"))]);
    for (i, e) in log.iter().enumerate().skip(1) {
        let used = scan::step(&mut s, day, e["budget"].as_u64().unwrap(), &mut cap_of).unwrap();
        assert_eq!(used, e["used"].as_u64().unwrap(), "block {i}");
        assert_eq!(scan_json(&s), e["scan"], "block {i}");
        assert_eq!(reduce_json(&s), e["reduce"], "block {i}");
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "block {i}");
        assert_eq!(s.len().0, e["n"].as_u64().unwrap(), "block {i}");
    }
    for (name, r) in [("A", a), ("B", b), ("C", c), ("D", d)] {
        for m in [1u8, 2] {
            let k = keys::rater_budget(&r, m);
            let want = &rs["budgetsAfter"][format!("{name}/{m}")];
            if want.is_null() {
                assert!(!chain_state::records::exists(&s, &k).unwrap(), "{name}/{m}");
            } else {
                let rb = typed::get::<RaterBudget, _>(&s, &k).unwrap();
                let got = serde_json::json!({"spent": rb.spent, "count": rb.count, "raterIndex": rb.rater_index});
                assert_eq!(&got, want, "{name}/{m}");
            }
        }
    }
}

#[test]
fn rating_scan_with_raters_leaving() {
    let v = section_5();
    let log = v["ratingScanWithLeaves"].as_array().unwrap();
    let mut s = State::new();
    let cat = id("category");
    let rs: Vec<B32> = (0..5).map(|i| id(&format!("leaver {i}"))).collect();
    for (i, r) in rs.iter().enumerate() {
        add_rating(&mut s, r, 1, &id(&format!("t{i}")), &cat, 10 + i as i64);
    }
    let day = log[0]["scan"]["scanDay"].as_u64().unwrap() as u32;
    typed::put(&mut s, &keys::binding_scan(), &typed::BindingScan { finished_day: day, ..Default::default() }).unwrap();
    let mut cap_of = fixed_caps(rs.iter().map(|r| (*r, 1_000)).collect());
    // One unit: the rater at index 4 is checked.
    assert_eq!(scan::step(&mut s, day, 1, &mut cap_of), Ok(log[0]["used"].as_u64().unwrap()));
    assert_eq!(scan_json(&s), log[0]["scan"]);
    // Raters 4, at the cursor, and 0 remove their only rating.
    for (e, i) in log[1..3].iter().zip([4usize, 0]) {
        let k = RatingKey { rater: rs[i], matter: 1, target_kind: 1, target: id(&format!("t{i}")), category: cat };
        lists::set(&mut s, &k, 0, 1, &[0; 32]).unwrap();
        assert_eq!(scan_json(&s), e["scan"], "{}", e["step"]);
    }
    for e in &log[3..] {
        let used = scan::step(&mut s, day, 10_000, &mut cap_of).unwrap();
        assert_eq!(used, e["used"].as_u64().unwrap(), "{}", e["step"]);
        assert_eq!(scan_json(&s), e["scan"]);
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]));
    }
}

#[test]
fn cap_over_the_days_clusters() {
    let c = section_5()["cap"].clone();
    let w = |n: &str| -> [u8; 20] { id(&format!("wallet {n}"))[..20].try_into().unwrap() };
    for n in ["a", "b", "c"] {
        assert_eq!(w(n).to_vec(), bytes(&c["leaves"][n]));
    }
    let (p, q) = (id("principal P"), id("principal Q"));
    let (cid, cid_c) = (id("cid"), id("cid c"));
    let leaf = |n: &str, cid: B32, identity_tdh: u64, wallet_tdh: u64, wallet_count: u8| TdhLeaf {
        wallet: w(n),
        cid,
        identity_tdh,
        wallet_tdh,
        wallet_count,
    };
    let low = c["lowIdentityTDH"].as_u64().unwrap();
    // Day 9 with a's cluster at identityTDH 1,000; day 10, "low", at 800,
    // below its wallets' 900.
    let mut held = HeldLists::new();
    let mut s = State::new();
    for (day, identity_tdh) in [(9u32, 1_000u64), (10, low)] {
        let mut leaves = vec![
            leaf("a", cid, identity_tdh, 300, 2),
            leaf("b", cid, identity_tdh, 600, 2),
            leaf("c", cid_c, 50, 50, 1),
        ];
        leaves.sort_by_key(|l| l.wallet);
        let roots = held.insert_lists(day, tdh::Lists { leaves, ..tdh::Lists::default() }).unwrap();
        typed::put(&mut s, &keys::tdh_day(day), &roots.tdh_day()).unwrap();
    }
    let on_day = |s: &mut State, day: u32| typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    on_day(&mut s, 9);
    for (who, anchor) in [(p, "a"), (q, "c")] {
        let pr = Principal { kind: 1, status: 1, created_height: 1, anchor: w(anchor), ..Principal::default() };
        typed::put(&mut s, &keys::principal(&who), &pr).unwrap();
    }
    let bind = |s: &mut State, n: &str, who: &B32| {
        bindings::bind(s, who, &w(n), 1, cid, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap()
    };
    bind(&mut s, "a", &p);
    bind(&mut s, "c", &q);
    bind(&mut s, "b", &q);
    let cases = c["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    let want = |i: usize| u128::from(cases[i]["want"].as_u64().unwrap());
    assert_eq!(cap::cap(&s, &held, &p).unwrap(), want(0), "{}", cases[0]["case"]);
    assert_eq!(cap::cap(&s, &held, &q).unwrap(), want(1), "{}", cases[1]["case"]);
    bindings::unbind(&mut s, &q, &w("b"), 0, &chain_exec::tdh::HeldLists::new()).unwrap();
    bind(&mut s, "b", &p);
    assert_eq!(cap::cap(&s, &held, &p).unwrap(), want(2), "{}", cases[2]["case"]);
    bindings::unbind(&mut s, &p, &w("b"), 0, &chain_exec::tdh::HeldLists::new()).unwrap();
    bind(&mut s, "b", &q);
    on_day(&mut s, 10);
    for i in [3, 4] {
        assert_eq!(cases[i]["leaves"], "low");
    }
    assert_eq!(cap::cap(&s, &held, &p).unwrap(), want(3), "{}", cases[3]["case"]);
    assert_eq!(cap::cap(&s, &held, &q).unwrap(), want(4), "{}", cases[4]["case"]);
    // The cap reads p's BoundAt list: one wallet each for P, two for Q.
    assert_eq!((cap::wallets_read(&s, &p).unwrap(), cap::wallets_read(&s, &q).unwrap()), (1, 2));
}

#[test]
fn admission_work() {
    // 5.4's Admission opWork for the reference's sample bodies, and the
    // least maxWork step 9 admits with one secp256k1 signature.
    use chain_tx::ops::{Op, PayoutRecipient, PayoutSet, PendingClaim, ProposalApprove, ProposalExecute, RepRead};
    use chain_tx::schema::{registry, Reader, Ty};
    use chain_tx::shared::Policy;
    let v = section_5();
    let cases = v["admissionWork"].as_array().unwrap();
    assert_eq!(cases.len(), 29, "25 and four of the award operations (1.13)");
    let params = chain_exec::Params::with_later_ops();
    // A body of zeros, for an operation whose body the opWork ignores.
    let zero = |c: u16| {
        let p = registry().primary_type(c, 1).unwrap();
        let name = registry().struct_names().find(|n| *n == format!("{p}Body")).unwrap();
        Op::from_value(c, &registry().zero(&Ty::Struct(name))).unwrap()
    };
    // The count a name gives: "of 16 members", "of 48", "with 256 reads".
    let count = |name: &str| -> usize {
        name.split(' ').filter_map(|w| w.parse().ok()).next().unwrap_or_else(|| panic!("{name}: a count"))
    };
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let op_type = op_code(c["op"].as_str().unwrap());
        let op = match op_type {
            code::POLICY_SET | code::RECOVERY_START | code::SHARED_CREATE => {
                let ce = bytes(&c["policyCe"]);
                let p = Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&ce)).unwrap())
                    .unwrap();
                match op_type {
                    code::POLICY_SET => Op::PolicySet(p),
                    code::RECOVERY_START => Op::RecoveryStart(p),
                    _ => Op::SharedCreate(p),
                }
            }
            code::PROPOSAL_APPROVE => {
                Op::ProposalApprove(ProposalApprove { proposal_id: [1; 32], approvals: vec![vec![1; 65]; count(name)] })
            }
            code::PROPOSAL_EXECUTE => {
                let n = if name.ends_with("no read") { 0 } else { count(name) };
                let reads = (0..n as u32).map(|i| RepRead { node: 0, approver: i }).collect();
                Op::ProposalExecute(ProposalExecute { proposal_id: [1; 32], rep_reads: reads })
            }
            code::PAYOUT_SET => {
                // "2 ACCOUNT and 1 ADDRESS recipients".
                let r = |kind: u8| PayoutRecipient { kind, id: [kind; 32], bps: 1 };
                Op::PayoutSet(PayoutSet { validator_key_id: [0; 32], recipients: vec![r(1), r(1), r(2)] })
            }
            code::PENDING_CLAIM => {
                Op::PendingClaim(PendingClaim { pending_ids: (0..count(name) as u8).map(|i| [i + 1; 32]).collect() })
            }
            // "with maxCredits 2", "with maxCredits 2,000, counted as
            // 1,024" (1.13).
            code::AWARD_CLAIM => {
                let n = name.split("maxCredits ").nth(1).unwrap().split(',').take(2).collect::<String>();
                let n = n.split(' ').next().unwrap().parse().unwrap();
                Op::AwardClaim(chain_tx::ops::AwardClaim { amount: 0, max_credits: n })
            }
            other => zero(other),
        };
        assert_eq!(op.code(), op_type, "{name}");
        let most = work::admission_op_work(&op, &params);
        assert_eq!(most, c["admissionOpWork"].as_u64(), "{name}");
        let least = work::admission_bound(
            &op,
            &[chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] }],
            &params,
            false,
        );
        assert_eq!(least, c["leastMaxWorkSecp"].as_u64(), "{name}");
    }
}

#[test]
fn keep_leave_admission() {
    // draft A (5.4): the state IDENTITY_KEEP's and IDENTITY_LEAVE's
    // handlers write at worst, which step 9's bound holds, record by
    // record as this crate's records come out.
    use chain_exec::typed::{AccountPolicy, Left};
    use chain_state::{queue, Overlay};
    use chain_tx::hash::address_word;
    use chain_tx::ops::Op;
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let k = &section_5()["keepLeaveAdmission"];
    let params = chain_exec::Params::with_later_ops();
    let ru_per_byte = u64::from(params.state_ru_per_byte);
    assert_eq!(k["stateRuPerByte"].as_u64(), Some(ru_per_byte));
    let empty = State::new();
    let size = |o: &Overlay<'_, State>| chain_exec::work::new_state_bytes(&empty, o.diff()).unwrap();
    let (p, w) = ([0x5a; 32], [0x5b; 20]);
    // KEEP: its Keep record, and on an empty queue its KEEP_DUE item's
    // QueueItem, QueueBucket and Queue records.
    let mut o = Overlay::new(&empty);
    chain_state::records::write(&mut o, &keys::keep(&p, &w), vec![]).unwrap();
    let keep = size(&o);
    assert_eq!(Some(keep), k["keep"]["Keep"].as_u64());
    let item = bindings::held::keep_due_item(&p, u64::MAX);
    queue::add(&mut o, queue::EXPIRY, u64::MAX - 1, item).unwrap();
    let worst = size(&o);
    let q = k["keep"]["QueueItem"].as_u64().unwrap()
        + k["keep"]["QueueBucket"].as_u64().unwrap()
        + k["keep"]["Queue"].as_u64().unwrap();
    assert_eq!(worst, keep + q);
    assert_eq!(Some(worst), k["keep"]["handlerWorstBytes"].as_u64());
    assert_eq!(worst, work::KEEP_HANDLER_STATE_BYTES);
    assert_eq!(Some(worst * ru_per_byte), k["keep"]["handlerWorstRu"].as_u64());
    // The bound with and without the policy read at its CE maximum (5.4).
    let bound_with = |op: &Op, policy: bool| {
        let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
        work::admission_bound(op, &[sig], &params, policy).unwrap()
    };
    let bound = |op: &Op| bound_with(op, false);
    assert_eq!(Some(bound(&Op::IdentityKeep)), k["keep"]["leastMaxWorkSecp"].as_u64());
    assert_eq!(Some(bound_with(&Op::IdentityKeep, true)), k["keep"]["leastMaxWorkSecpWithPolicy"].as_u64());
    // LEAVE: its Left record, and the most AccountPolicy grows when 1.9
    // rewrites a policy of sixteen single-MEMBER rules as ALL over the
    // fifteen members still bound.
    let mut o = Overlay::new(&empty);
    typed::put(&mut o, &keys::left(&p, &w), &Left { day: u32::MAX }).unwrap();
    assert_eq!(Some(size(&o)), k["leave"]["Left"].as_u64());
    let n = k["leave"]["policyMembersCeMax"].as_u64().unwrap() as u8;
    let members: Vec<PolicyMember> = (0..n).map(|i| PolicyMember { kind: 1, id: address_word(&[i + 1; 20]) }).collect();
    let one = vec![PolicyNode::new(1, vec![], vec![0])];
    let before = Policy::from_rules(members.clone(), vec![(1, one.clone()), (2, one.clone()), (3, one)]);
    let mut all: Vec<PolicyNode> = (0..n - 1).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
    all.push(PolicyNode::new(2, (0..n - 1).collect(), vec![]));
    let after = Policy::from_rules(members[1..].to_vec(), vec![(1, all.clone()), (2, all.clone()), (3, all)]);
    let rec_size = |pol: Policy, seq: u64| {
        let mut o = Overlay::new(&empty);
        typed::put(&mut o, &keys::account_policy(&p), &AccountPolicy { policy: pol, pending: None, seq }).unwrap();
        size(&o)
    };
    let (b, a) = (rec_size(before, 0), rec_size(after, 1));
    assert_eq!((Some(b), Some(a)), (k["leave"]["policyBeforeBytes"].as_u64(), k["leave"]["policyAfterBytes"].as_u64()));
    assert_eq!(Some(a - b), k["leave"]["policyGrowth"].as_u64());
    let worst = k["leave"]["Left"].as_u64().unwrap() + (a - b);
    assert_eq!(Some(worst), k["leave"]["handlerWorstBytes"].as_u64());
    assert_eq!(worst, work::LEAVE_HANDLER_STATE_BYTES);
    assert_eq!(Some(worst * ru_per_byte), k["leave"]["handlerWorstRu"].as_u64());
    assert_eq!(Some(bound(&Op::IdentityLeave)), k["leave"]["leastMaxWorkSecp"].as_u64());
    assert_eq!(Some(bound_with(&Op::IdentityLeave, true)), k["leave"]["leastMaxWorkSecpWithPolicy"].as_u64());
    // The bound does not read maxSharedMembers, which may fall below a
    // policy set before it.
    for (m, least) in k["leave"]["leastMaxWorkSecpByMaxSharedMembers"].as_object().unwrap() {
        assert_eq!(least.as_u64(), Some(bound_with(&Op::IdentityLeave, true)), "maxSharedMembers {m}");
    }
}

#[test]
fn rating_scan_over_bound_wallets() {
    // draft A's ratingScanWallets (5.6): one unit per block, each rater
    // checked costs 3,000 RU plus 1,000 per bound wallet its cap reads,
    // and the cap comes from the day's leaves (5.5). A day applied
    // mid-scan is read by the raters checked after it, and scanned only
    // once the scan under way ends.
    let v = section_5();
    let s = scan_log(&v["ratingScanWallets"]);
    let rw = &v["ratingScanWallets"];
    let names: Vec<(String, B32)> =
        rw["principals"].as_object().unwrap().iter().map(|(n, p)| (n.clone(), b32(p))).collect();
    for (name, r) in &names {
        for m in [1u8, 2] {
            let k = keys::rater_budget(r, m);
            let want = &rw["budgetsAfter"][format!("{name}/{m}")];
            if want.is_null() {
                assert!(!chain_state::records::exists(&s, &k).unwrap(), "{name}/{m}");
            } else {
                let rb = typed::get::<RaterBudget, _>(&s, &k).unwrap();
                let got = serde_json::json!({"spent": rb.spent, "count": rb.count, "raterIndex": rb.rater_index});
                assert_eq!(&got, want, "{name}/{m}");
            }
        }
    }
}

#[test]
fn a_scan_takes_the_current_day_as_it_starts() {
    // draft B's ratingScanSkipsDays (5.6): two days are applied after the
    // scan's first check. The raters checked after them read the later
    // day's caps, and the next scan starts on that day, so the day between
    // is never scanned: P keeps the later day's cap of 80, where the day
    // between gave 50.
    let v = section_5();
    let rs = &v["ratingScanSkipsDays"];
    let s = scan_log(rs);
    let p = b32(&rs["principals"]["P"]);
    let rb = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&p, 1)).unwrap();
    assert_eq!(serde_json::json!(rb.spent), rs["pSpentAfter"]);
}

/// A scan log over bound wallets, one unit per block, each entry's scan,
/// reduction, RU and root as the vector's; returns the state after. The
/// reference's tree holds no TdhDay record, and none for Meta's day: the
/// cap here reads them from an overlay of the day the block reads.
fn scan_log(rw: &Json) -> State {
    use chain_state::Overlay;
    let log = rw["log"].as_array().unwrap();
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(s.roots().0, b32(&log[0]["appStateRoot"]));
    let names: Vec<(String, B32)> =
        rw["principals"].as_object().unwrap().iter().map(|(n, p)| (n.clone(), b32(p))).collect();
    // The bound wallets are the vector's.
    for (n, p) in &names {
        let want: Vec<[u8; 20]> = rw["bound"][n]
            .as_str()
            .unwrap()
            .chars()
            .map(|c| bytes(&rw["wallets"][c.to_string()]).try_into().unwrap())
            .collect();
        assert_eq!(bindings::bound_wallets(&s, p).unwrap(), want, "{n}");
    }
    let mut held = HeldLists::new();
    let mut records = std::collections::BTreeMap::new();
    for (d, leaves) in rw["days"].as_object().unwrap() {
        let mut leaves: Vec<TdhLeaf> = leaves
            .as_array()
            .unwrap()
            .iter()
            .map(|l| TdhLeaf {
                wallet: bytes(&l["wallet"]).try_into().unwrap(),
                cid: b32(&l["cid"]),
                identity_tdh: l["identityTDH"].as_u64().unwrap(),
                wallet_tdh: l["walletTDH"].as_u64().unwrap(),
                wallet_count: l["walletCount"].as_u64().unwrap() as u8,
            })
            .collect();
        leaves.sort_by_key(|l| l.wallet);
        let day: u32 = d.parse().unwrap();
        let roots = held.insert_lists(day, tdh::Lists { leaves, ..tdh::Lists::default() }).unwrap();
        records.insert(day, roots.tdh_day());
    }
    let day_of = |e: &Json| e.get("day").or(e.get("tdhCycleCurrent")).and_then(Json::as_u64).unwrap() as u32;
    let mut cur = day_of(&log[0]);
    let mut checked: Option<(String, u64, u128)>;
    let name_of = |p: &B32| names.iter().find(|(_, x)| x == p).unwrap().0.clone();
    for (i, e) in log.iter().enumerate().skip(1) {
        if let Some(d) = e.get("applied") {
            // The day is applied and its binding pass ends.
            cur = d.as_u64().unwrap() as u32;
            typed::put(&mut s, &keys::binding_scan(), &typed::BindingScan { finished_day: cur, ..Default::default() })
                .unwrap();
            // ratingScanSkipsDays' tree holds Meta, which names the day.
            if chain_state::records::exists(&s, &keys::meta()).unwrap() {
                typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: cur }).unwrap();
            }
            assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "entry {i}");
            continue;
        }
        assert_eq!(day_of(e), cur, "entry {i}");
        let reducing = reduce_json(&s);
        let day_record = records[&cur].clone();
        checked = None;
        let mut cap_of = |view: &dyn StateView, r: &B32| -> Result<u128, ExecError> {
            let mut o = Overlay::new(view);
            typed::put(&mut o, &keys::meta(), &Meta { tdh_cycle_current: cur })?;
            typed::put(&mut o, &keys::tdh_day(cur), &day_record)?;
            let c = cap::cap(&o, &held, r)?;
            checked = Some((name_of(r), cap::wallets_read(view, r)?, c));
            Ok(c)
        };
        let used = scan::step(&mut s, cur, e["budget"].as_u64().unwrap(), &mut cap_of).unwrap();
        assert_eq!(used, e["used"].as_u64().unwrap(), "entry {i}");
        assert_eq!(scan_json(&s), e["scan"], "entry {i}");
        assert_eq!(reduce_json(&s), e["reduce"], "entry {i}");
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "entry {i}");
        match (&checked, e.get("checked")) {
            (Some((n, wallets, c)), Some(want)) => {
                // ratingScanWallets names the rater, its wallets and its
                // cap; ratingScanSkipsDays the rater and its cap.
                let got = if want.get("rater").is_some() {
                    serde_json::json!({"rater": n, "wallets": wallets, "cap": *c as u64})
                } else {
                    serde_json::json!({n.as_str(): *c as u64})
                };
                assert_eq!(&got, want, "entry {i}");
                assert_eq!(used, scan::RATER_CHECK_WORK + cap::CAP_WALLET_WORK * wallets, "entry {i}");
            }
            (None, None) => {
                if let Some(red) = e.get("reduced") {
                    assert!(!reducing.is_null(), "entry {i}");
                    assert_eq!(red["rater"].as_str().map(|n| b32(&rw["principals"][n])), Some(b32(&reducing["rater"])));
                    assert_eq!(used, scan::RATING_REDUCED_WORK, "entry {i}");
                }
            }
            other => panic!("entry {i}: {other:?}"),
        }
    }
    s
}

#[test]
fn the_chain_ids_vector() {
    // 1.1 and 5.3's `chainIds`: the block chain's
    // NETWORK_ID, `6529-chain-1`'s, and the daily network's, chain 2's,
    // apart. A TDH_DAILY_APPLY applied on a chain of the chain's own ID
    // (`daily::apply`) gives the daily cycle root, the one the daily
    // validators sign, and the export accumulator over it; a block vote's
    // digest binds the chain's ID. The mutation's cycle root, under the
    // chain's ID, is not the applied one.
    use chain_tx::consensus::{ChainCheckpoint, ChainVote};
    use chain_tx::ids::{CHAIN_ID_CHAIN_1, DAILY_NETWORK_ID, NETWORK_ID_CHAIN_1};
    let v = section_5();
    let c = &v["chainIds"];
    assert_eq!(b32(&c["chainNetworkId"]), NETWORK_ID_CHAIN_1);
    assert_eq!(b32(&c["dailyNetworkId"]), DAILY_NETWORK_ID);
    assert_eq!(c["chainIdString"].as_str(), Some(CHAIN_ID_CHAIN_1));
    let h = header(&c["tdhHeader"]);
    let params = chain_exec::Params::with_later_ops_at(NETWORK_ID_CHAIN_1, h.cycle_day);
    assert_eq!(params.rules.network_id, NETWORK_ID_CHAIN_1);
    let time_ms = u64::from(h.cycle_day) * 86_400_000 + APPLY_FROM_MS;
    let applied =
        daily::apply(&mut State::new(), &h.system_item(), &ApplyContext { params: &params, time_ms }).unwrap();
    assert_eq!(applied.cycle_root, b32(&c["cycleRoot"]), "the daily network's cycle root");
    assert_eq!(h.daily_cycle_root(), applied.cycle_root);
    let mut acc = daily::export_acc();
    acc.push(applied.cycle_root);
    assert_eq!(acc.root(), b32(&c["tdhExportAcc"]));
    let m = &c["mutation"];
    assert_ne!(applied.cycle_root, b32(&m["cycleRoot"]), "not the chain's");
    let x = &c["vote"];
    let cp = |j: &Json| ChainCheckpoint { epoch: j["epoch"].as_u64().unwrap(), root: b32(&j["root"]) };
    let vote = ChainVote {
        slot: x["slot"].as_u64().unwrap(),
        head: b32(&x["head"]),
        source: cp(&x["source"]),
        target: cp(&x["target"]),
        roster_root: b32(&x["rosterRoot"]),
    };
    assert_eq!(vote.digest(&NETWORK_ID_CHAIN_1), b32(&c["voteDigest"]));
    assert_eq!(vote.digest(&DAILY_NETWORK_ID), b32(&c["voteDigestUnderDaily"]));
}

/// `midDayGenesis` (the reference's vector; 7.2's "a day's slots run
/// from the later of its start and T0, so a short first day counts its
/// own", the draft rules): a chain whose entry 0
/// starts at 12:00 of day N0. Its day N0 has the 1,440 slots from T0 to the
/// day's end, N0 + 1 the full 2,880 (`settle::day_slots` over the block's
/// clock: the schedule's slots, slot 0's start T0). Day N0's settle starts
/// at slot 1,448 with those 1,440 slots: its D, Q, the day's vote total
/// and keys, and its work are the vector's, and each of its three keys,
/// each the proposer of one of day N0's blocks, takes the vector's award,
/// its share of the proposers' half cut over the 1,440 slots.
#[test]
fn a_genesis_mid_day() {
    use chain_econ::daily::{share, start_range, DayIn, DayKey};
    use chain_exec::params::Params;
    use chain_exec::settle::{day_slots, SlotClock};
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let m = &all["5"]["midDayGenesis"];
    let n = |v: &Json| v.as_u64().unwrap();
    let int = |v: &Json| v.as_str().map_or_else(|| u128::from(v.as_u64().unwrap()), |s| s.parse().unwrap());
    let e = &m["entry0"];
    let entry = chain_tx::schedule::Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params: e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect(),
        params_hash: b32(&e["paramsHash"]),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: b32(&e["programIdsRoot"]),
    };
    let nid = b32(&m["anchor"]["header"]["networkId"]);
    let sched = chain_tx::schedule::Schedule::new(vec![entry], nid);
    // The block's clock, as settle::run builds it.
    let epoch = |x: u64| sched.epoch(x).unwrap_or(u64::MAX);
    let slot_at = |t: u64| sched.slot_at_ms(t).unwrap_or(0);
    let t0_ms = sched.slot_start_ms(0).unwrap();
    assert_eq!(t0_ms, n(&m["t0"]));
    let clock = SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms };
    let n0 = (t0_ms / 86_400_000) as u32;
    assert_eq!(t0_ms % 86_400_000, 43_200_000, "T0 at 12:00");
    let slots = &m["daySlots"];
    assert_eq!(day_slots(&clock, n0), int(&slots["N0"]));
    assert_eq!(day_slots(&clock, n0 + 1), int(&slots["N0 + 1"]));
    assert_eq!(day_slots(&clock, n0 - 1), 0, "a day that ends before T0");
    // Day N0's settle, its keys the proposers of its blocks.
    let blocks = m["blocks"].as_array().unwrap();
    let mut keys: Vec<(B32, u128)> = Vec::new();
    for b in blocks.iter().filter(|b| n(&b["cycleDay"]) as u32 == n0) {
        let k = b32(&b["proposer"]["keyId"]);
        match keys.iter_mut().find(|(x, _)| *x == k) {
            Some(e) => e.1 += 1,
            None => keys.push((k, 1)),
        }
    }
    let at = blocks.iter().find(|b| b.get("settleStart").is_some()).unwrap();
    let st = &at["settleStart"];
    assert_eq!(n(&st["day"]) as u32, n0);
    let rules = Params::new(sched.rules_at(n(&at["slot"])).unwrap().clone()).settle_rules().unwrap();
    let day_keys: Vec<DayKey> =
        keys.iter().map(|(k, b)| DayKey { key_id: *k, blocks: *b, votes: 0, incident: 0 }).collect();
    let days = [DayIn { day: n0, slots: day_slots(&clock, n0), vote_total: int(&st["voteTotal"]), keys: &day_keys }];
    let start = start_range(&rules, 0, int(&st["forfeitPool"]), &days).unwrap();
    let d = &start[0];
    assert_eq!(
        (d.issuance, d.returned, days[0].slots, u128::from(d.keys), u128::from(d.work)),
        (int(&st["issuance"]), int(&st["returned"]), int(&st["slots"]), int(&st["keys"]), int(&st["work"])),
        "day N0's start"
    );
    let units = at["settleUnits"].as_array().unwrap();
    for (k, b) in &keys {
        let u = units.iter().find(|u| b32(&u["keyId"]) == *k).unwrap();
        let award = share(&d.splits.proposer_issue, k, *b).unwrap() + share(&d.splits.voter_issue, k, 0).unwrap();
        assert_eq!(award, int(&u["record"]["award"]), "key {:?}'s award", &k[..4]);
    }
}
