//! CHAIN-SPEC 3.3 and 3.4's vectors (`vectors.json` "3", the network
//! draft A) through `chain_tx::schedule`: entry 0's leaf and
//! `ruleScheduleRoot`; the three entries' ScheduleFile, roots, clock and
//! `slotAt`; every invalid schedule's failures, the rule-set ones and the
//! schedule's; and the release list's cases, each entry taken or each
//! reason, and the lists ignored whole. The vectors put the first chain's
//! switch at rule version 7, after rows 1 to 6; the crate's row 7 comes
//! before it, so a schedule reaching their switch is checked on the
//! crate's table with its failures moved (`common::switch_map`).

mod common;

use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::params::Param;
use chain_tx::rules::RULE_V5_FEE_RESOURCES;
use chain_tx::schedule::{
    check_list_entry, check_list_history_pruned, decode_list_schedule, decode_schedule_file, encode_list_schedule,
    encode_schedule_file, rule_v5_fee_params, schedule_root, take_list, Entry, ListItem, Schedule,
};
use common::switch_map;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn three() -> Value {
    vectors()["3"].clone()
}

const NID: B32 = NETWORK_ID_VALIDATOR_2;

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn entry(e: &Value) -> Entry {
    let params: Vec<Param> =
        e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, unhex(s(&p["value"])).unwrap())).collect();
    Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params,
        params_hash: b32(&e["paramsHash"]),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: b32(&e["programIdsRoot"]),
    }
}

fn entries(v: &Value) -> Vec<Entry> {
    v.as_array().unwrap().iter().map(entry).collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| s(x).to_string()).collect()
}

#[test]
fn entry_0_and_its_root() {
    let all = vectors();
    let x = &all["3"];
    let e0 = entry(&x["entry0"]["entry"]);
    assert_eq!(hex(&e0.leaf()), s(&x["entry0"]["leaf"]));
    assert_eq!(hex(&schedule_root(std::slice::from_ref(&e0))), s(&all["3"]["ruleScheduleRoot"]));
    let sched = Schedule::new(vec![e0], NID);
    assert_eq!(sched.check(), Vec::<String>::new());
}

/// `"3".ruleV5Floors` (P61 3.2, 3.3): rule version 5's entry, after rule
/// versions 2 to 4, sets both fee resources at chain-tx's
/// `RULE_V5_FEE_RESOURCES`, its params holding `rule_v5_fee_params()` byte
/// for byte, and the schedule is valid, with the vector's leaves and root;
/// the same values as a list entry at rule version 4 are refused in the
/// reference's words.
#[test]
fn rule_version_5s_fee_floors() {
    let x = three()["ruleV5Floors"].clone();
    let es = entries(&x["entries"]);
    let sched = Schedule::new(es.clone(), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    assert_eq!((sched.rules(3).unwrap().version, sched.rules(4).unwrap().version), (4, 5));
    assert_eq!(sched.rules(4).unwrap().fee_resources, RULE_V5_FEE_RESOURCES);
    for (key, value) in rule_v5_fee_params() {
        assert!(es[4].params.contains(&(key, value.clone())), "0x{key:04X}");
        let name = format!("feeResource.{}", key - 0x0710);
        assert_eq!(n(&x["ruleV5Fees"][&name]["key"]), u64::from(key));
        assert_eq!(unhex(s(&x["ruleV5Fees"][&name]["value"])).unwrap(), value);
    }
    for (e, leaf) in es.iter().zip(x["leaves"].as_array().unwrap()) {
        assert_eq!(hex(&e.leaf()), s(leaf));
    }
    assert_eq!(hex(&schedule_root(&es)), s(&x["ruleScheduleRoot"]));
    let listed = entry(&x["listEntry"]);
    let (announced, published) = (n(&x["announcedMs"]), n(&x["listPublishedMs"]));
    assert_eq!(check_list_entry(&es[..4], &[], &listed, announced, published, NID), strings(&x["listFailures"]));
}

#[test]
fn three_entries() {
    let x = three()["threeEntries"].clone();
    let es = entries(&x["entries"]);
    assert_eq!(es.len(), 3);
    // The ScheduleFile, both ways, and the root after each activation.
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(hex(&file), s(&x["scheduleFile"]));
    assert_eq!(decode_schedule_file(&file).unwrap(), es);
    for (i, root) in x["roots"].as_array().unwrap().iter().enumerate() {
        assert_eq!(hex(&schedule_root(&es[..=i])), s(root), "root {i}");
    }
    let sched = Schedule::new(es.clone(), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    // The clock across both switches.
    let rows = x["clock"].as_array().unwrap();
    assert_eq!(rows.len(), 14);
    for c in rows {
        let slot = n(&c["slot"]);
        let r = sched.rules_at(slot).unwrap();
        let got = [
            sched.slot_start_ms(slot).unwrap(),
            sched.epoch(slot).unwrap(),
            sched.cycle_day(slot).unwrap(),
            u64::from(es[sched.index_at(slot).unwrap()].rule_version),
            u64::from(r.slot_ms),
            r.block_max_bytes as u64,
        ];
        let want = ["startMs", "epoch", "cycleDay", "ruleVersion", "slotMs", "blockMaxBytes"].map(|k| n(&c[k]));
        assert_eq!(got, want, "slot {slot}");
        assert_eq!(sched.activated(slot).len(), sched.index_at(slot).unwrap() + 1);
    }
    for t in x["slotAtMs"].as_array().unwrap() {
        assert_eq!(sched.slot_at_ms(n(&t["ms"])), t["slot"].as_u64(), "{t}");
    }
}

/// Every invalid schedule, its failures exactly: 3.2's rules on each rule
/// set, the params' decoding, and 3.3 and 3.4's schedule rules, 3.4 rule
/// 6's issuanceStartDay and currencyAsset among them. The [L] cases run
/// under rule set L (appendix A), whose entry 0 sets the 22 [L] keys too.
/// The switch's (3.6) run at rule version 2, which registers rule version
/// 1's keys.
#[test]
fn invalid_schedules() {
    let x = three();
    let cases = x["invalidSchedules"].as_array().unwrap();
    // At draft B the 107th: a later entry raising faultWindowDays by 2. At
    // draft C 3.2's budget rule's twelve, one step under each row of
    // leastSystemWorkBps, its commit rule's one past the edge and rule set
    // L's entry 0 as a release schedule (3.3); maxCandidates
    // falling (3.4); 3.2's FAULTS rules' five, FAULTS at 4,095
    // and 4,097 bytes and at 3 and 5 items, and maxRosterKeys one past 8.5's
    // seats edge, 14,921; the four of 7.5's new keys at their
    // ranges' ends, offRosterSettleDays 0 and 32, offRosterWorkBps 0 and
    // 10,001; vestDust 0, which 7.4's reverse-crossing bound
    // refuses (3.2's "vestDust positive"); entry 0 inside its
    // day at 12:01, off an epoch boundary, and at 22:00, less than an epoch
    // before rosterFixMs (3.4 rule 2, midDayGenesis); entry 0
    // at 00:00 under a 2-minute rosterFixMs and a 4-minute epoch, the day's
    // start held to the fix; the zero divisors, each refused for
    // that alone (`the_zero_divisors_are_refused_alone`); the
    // entry after a zero slot, checked but for its two slot rules
    // (`the_entry_after_a_zero_slot`); a later entry's own zero
    // slot 30 s off a UTC day start and at a wrong activation slot, each
    // refused for that alone too; both divisors 0 at once, the
    // entry a slot off after a slotsPerEpoch 0 entry, and entry 0 without
    // faultWindowDays or slotMs, then an entry setting it
    // (`a_missing_key_is_refused_alone`); an entry lowering
    // maxCandidates after a slotsPerEpoch 0 entry that keeps slotMs. At
    // draft O the 114th, "rule version skips: 3 after 1", sets rule version
    // 3's two keys, P 4 and vestRule 2 (rule version 3's entry). At
    // draft P the 149th, appended last: a switch at rule version 4
    // raising vestRule from 1 to 2, refused by 3.4 rule 6, the switch
    // keeping vestRule (`a_switch_keeps_vest_rule`); the same
    // switch at rule version 5, after rule version 4's entry. At draft S
    // the 150th, appended last: an empty entry of rule version 6, which no
    // release knows, read with rule version 1's keys alone (3.3), so
    // vestRule reads 1 and falls (`an_unknown_rule_versions_entry_reads_
    // rule_version_1s_keys`). At the reference, rule version 5's text, the 149th
    // and 150th take rule version 5's entry before the switch, now at 6,
    // and the unknown version is 7; thirteen more, appended last, are 3.2's
    // rules over rule version 5's keys (`rule_version_5s_key_rules`).
    assert_eq!(cases.len(), 164);
    let mut schedule_rules = 0;
    let (mut differ, mut switch_round, mut on_crate) = (Vec::new(), 0, 0);
    for c in cases.iter() {
        let name = s(&c["name"]);
        let es = entries(&c["entries"]);
        for (e, ce) in es.iter().zip(c["paramsCe"].as_array().unwrap()) {
            assert_eq!(hex(&chain_tx::params::encode_params(&e.params)), s(ce), "{name}");
        }
        let want = strings(&c["failures"]);
        assert!(!want.is_empty(), "{name}");
        let l = name.starts_with("[L] ");
        // Rule set L's entry 0 as a release schedule (3.3, draft C) runs
        // under the shipped registry, which refuses its [L] keys.
        let shipped_l = name.starts_with("rule set L's entry 0 as a release schedule");
        assert_eq!(l || shipped_l, es.first().is_some_and(|e| e.params.len() == 103), "{name}: rule set L's entry 0");
        // From the vectors' switch on, the crate's table.
        if switch_map::first_past(&es).is_some() {
            assert!(!l, "{name}: rule set L doesn't reach the switch");
            on_crate += 1;
        }
        // KNOWN DIVERGENCE by exact case, pin ahead of code (8.1): the pin
        // bounds maxValidatorKeysPerAccount 1 to 63; 0.31.2's code and Lean
        // model keep 1 to 64, so 0 and 65 are refused in the code's words
        // and 64 is valid.
        let mut code_takes = false;
        let want: Vec<String> = match name {
            "maxValidatorKeysPerAccount 64: four days' adds pass the key list's 8-bit count, with AUTH's bytes room for them" => {
                assert_eq!(want, ["entry 1: maxValidatorKeysPerAccount from 1 to 63: four days' adds fit the key list's 8-bit count (8.1)"], "{name}: the pin's words");
                code_takes = true;
                Vec::new()
            }
            "maxValidatorKeysPerAccount 65: past an authorization's 64 keys, with AUTH's bytes room for them" => {
                assert_eq!(want, ["entry 1: maxValidatorKeysPerAccount from 1 to 63: four days' adds fit the key list's 8-bit count (8.1)"], "{name}: the pin's words");
                vec!["entry 1: maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"
                    .to_string()]
            }
            "maxValidatorKeysPerAccount 0" => {
                assert_eq!(want, ["entry 1: maxValidatorKeysPerAccount from 1 to 63: four days' adds fit the key list's 8-bit count (8.1)"], "{name}: the pin's words");
                vec!["entry 1: maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"
                    .to_string()]
            }
            _ => want,
        };
        let want = switch_map::failures(&es, &want);
        let es = switch_map::to_crate(&es, NID);
        let net = switch_map::mapped_domain(&es, NID);
        let got = if l { Schedule::new_l(es, NID) } else { Schedule::new(es, net) }.check();
        if c["entries"].as_array().unwrap().iter().any(|e| n(&e["ruleVersion"]) == 2) {
            switch_round += 1;
        }
        if got != want {
            differ.push(format!("{name}: got {got:?}, want {want:?}"));
        }
        // The known divergence's 64, which the code takes, is no schedule
        // rule's.
        if code_takes {
            continue;
        }
        if want.iter().all(|f| {
            [
                "starts at slot 0 with version 1",
                "issuanceStartDay is its day",
                "not at a UTC day boundary",
                "activation slot",
                "rule version stays or goes up by one",
                "activation times strictly increase",
                "paramsHash",
                "a schedule holds at least one entry",
                "an epoch or more before rosterFixMs",
            ]
            .iter()
            .any(|r| f.ends_with(r))
        }) {
            schedule_rules += 1;
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    // The 149th and the 150th, and the last two of rule version 5's keys,
    // at the switch.
    assert_eq!(on_crate, 4, "the cases reaching the vectors' switch");
    // The 149th's and the 150th's rule versions 2 to 6 after entry 0
    // among them, and the thirteen of rule version 5's keys.
    assert_eq!(switch_round, 20, "the cases with a rule version 2 entry");
    // Each schedule rule of 3.4 once, a schedule with no entries, an
    // entry at activation slot 2^64 - 1, whose sum is exact, entry 0 at
    // rule version 2, which registers keys now, entry 0's two inside its
    // day, and entry 0 at its day's start under a fix below an epoch.
    assert_eq!(schedule_rules, 13, "the schedule's own rules");
}

/// 3.3: an entry of a rule version no release knows
/// reads rule version 1's keys alone. chain-tx registers no key at such a
/// version (`Rules::registered` is empty there); rule version 1's keys are
/// read as held, and rule version 3's, 4's and 5's through accessors that
/// give rule version 1's values where their key isn't registered: vestRule
/// 1 (`Rules::vest_rule`), no proposer window, no backup and tdhAgreeMode
/// 0. `invalidSchedules`' 150th: the first chain's rule versions 1 to 7,
/// row 6 (P61 1.14) and the switch last, then an empty entry of rule
/// version 8, refused for vestRule's fall alone, none of rule version 3's,
/// 4's, 5's or row 6's rules read there. On the crate's table
/// (`common::switch_map`) row 7, row 8's handle limits, row 9, the pTDH
/// row and rows 11 to the table's last come before the switch, and the
/// version no release knows is the one after it, refused at the switch's
/// own entry index; rows 7 onward's keys are not read there either.
#[test]
fn an_unknown_rule_versions_entry_reads_rule_version_1s_keys() {
    let x = three();
    let c = &x["invalidSchedules"].as_array().unwrap()[150];
    assert!(s(&c["name"]).starts_with("an empty entry of a rule version no release knows"), "{}", s(&c["name"]));
    let es = entries(&c["entries"]);
    assert_eq!(es.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(es[7].params.is_empty(), "rule version 8's entry sets no key");
    let want = ["entry 7: vestRule never falls (7.4)"];
    assert_eq!(strings(&c["failures"]), want);
    let sw = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    let past = sw + 1;
    let es = switch_map::to_crate(&es, NID);
    let net = switch_map::mapped_domain(&es, NID);
    assert_eq!(es.iter().map(|e| e.rule_version).collect::<Vec<_>>(), (1..=past).collect::<Vec<_>>());
    let sched = Schedule::new(es, net);
    assert_eq!(sched.check(), [format!("entry {sw}: vestRule never falls (7.4)")]);
    let (sw, unknown) = (sched.rules(sw as usize - 1).unwrap(), sched.rules(sw as usize).unwrap());
    assert_eq!((sw.vest_rule(), unknown.vest_rule()), (2, 1), "vestRule 2 at the switch, read as 1 at {past}");
    assert_eq!(
        (unknown.proposer_window(), unknown.backup_delay()),
        (0, 0),
        "rule version 3's and 4's keys not read at {past}"
    );
    assert_eq!((sw.tdh_agree_mode(), unknown.tdh_agree_mode()), (1, 0), "rule version 5's keys not read at {past}");
    assert!(sched.rules(5).unwrap().identities() && !unknown.identities(), "row 6's keys not read at {past}");
    assert!(sched.rules(6).unwrap().waves() && sw.waves() && !unknown.waves(), "row 7's keys not read at {past}");
    let handles = sched.rules(7).unwrap().handle_limits() && sw.handle_limits() && !unknown.handle_limits();
    assert!(handles, "row 8's keys not read at {past}");
    let row9 = |r: &chain_tx::rules::Rules| chain_tx::params::KEYS_ROW9.iter().all(|k| r.registered().contains(k));
    assert!(
        row9(sched.rules(8).unwrap()) && row9(sw) && unknown.registered().is_empty(),
        "row 9's keys not read at {past}"
    );
    assert!(sched.rules(9).unwrap().ptdh() && sw.ptdh() && !unknown.ptdh(), "the pTDH row's keys not read at {past}");
    let row17 =
        |r: &chain_tx::rules::Rules| chain_tx::params::KEYS_ROW17_ADDED.iter().all(|k| r.registered().contains(k));
    assert!(row17(sched.rules(16).unwrap()) && row17(sw) && !row17(sched.rules(15).unwrap()), "row 17's keys");
    assert!(sw.payments_held() && sw.champions() && sw.wallet_cosign_open(), "the switch keeps row 17's");
    assert!(
        !unknown.payments_held() && !unknown.champions() && !unknown.wallet_cosign_open(),
        "row 17's not read at {past}"
    );
    let row18 =
        |r: &chain_tx::rules::Rules| chain_tx::params::KEYS_ROW18_ADDED.iter().all(|k| r.registered().contains(k));
    assert!(row18(sched.rules(17).unwrap()) && row18(sw) && !row18(sched.rules(16).unwrap()), "row 18's keys");
    assert!(sw.bridge() && sw.eth_approvals() && sw.escrow_read_strict, "the switch keeps row 18's");
    assert!(!unknown.bridge() && !unknown.eth_approvals(), "row 18's not read at {past}");
    assert!(
        sw.joint_19()
            && sw.champion_keys()
            && sw.network()
            && sw.wallet_delegates()
            && !unknown.network()
            && !unknown.joint_19(),
        "row 19 features stop after the switch"
    );
    let row11 =
        |r: &chain_tx::rules::Rules| chain_tx::params::KEYS_ROW11_ADDED.iter().all(|k| r.registered().contains(k));
    assert!(row11(sched.rules(10).unwrap()) && row11(sw), "row 11's keys at 11 and the switch");
}

/// 3.2's rules over rule version 5's keys (8.10) in the reference's words
/// and order, which `invalid_schedules` replays through chain-tx's check:
/// `invalidSchedules`' last thirteen, each on the first chain's rule
/// versions 1 to 5. Rule version 5's entry without its six keys, refused
/// for that alone (3.4); ten one past a range's end at rule version 5's
/// entry; the switch, at rule version 7 after row 6, setting tdhAgreeMode
/// 0; and a switch breaking all six at once, their order. The last two
/// reach the vectors' switch, so they are checked on the crate's table,
/// row 7, row 8's handle limits, row 9 and the pTDH row before the switch
/// at 11 (`common::switch_map`), refused at entry 10.
#[test]
fn rule_version_5s_key_rules() {
    let x = three();
    let cases = &x["invalidSchedules"].as_array().unwrap()[151..];
    assert_eq!(cases.len(), 13);
    assert_eq!(strings(&cases[0]["failures"]), ["entry 4: 6 registered keys without a value"]);
    for c in &cases[1..11] {
        let name = s(&c["name"]);
        assert!(name.starts_with("rule version 5's entry at "), "{name}");
        let es = entries(&c["entries"]);
        assert_eq!(es.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5], "{name}");
        let got = strings(&c["failures"]);
        let rule = got.first().map(String::as_str).unwrap_or_default();
        let ends = rule.ends_with("(8.10)") || rule.ends_with("(8.10, 5.4)");
        assert!(got.len() == 1 && rule.starts_with("entry 4: ") && ends, "{name}: {got:?}");
    }
    assert_eq!(strings(&cases[11]["failures"]), ["entry 6: tdhAgreeMode 1 under $6529 (3.6, 8.10)"]);
    let all = strings(&cases[12]["failures"]);
    assert_eq!(
        all,
        [
            "entry 6: tdhAgreeMode 0 or 1 (8.10)",
            "entry 6: tdhAgreeMode 1 under $6529 (3.6, 8.10)",
            "entry 6: tdhPendingDays from 1 to 7, so the window holds at most 8 days (8.10)",
            "entry 6: tdhAttestItemsMax from 1 to SYSTEM's maxItems less one, so the apply fits beside them (8.10)",
            "entry 6: tdhAttestKeysMax from 1 to 4,096 (8.10, 5.4)",
            "entry 6: 3/4 <= tdhFloorNum / tdhFloorDen <= 1, so the bar is above half of W - F (8.10)",
        ]
    );
    let es = entries(&cases[12]["entries"]);
    let moved = switch_map::failures(&es, &all);
    let at = format!("entry {}: ", chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1);
    assert!(moved.iter().all(|f| f.starts_with(&at)), "{moved:?}");
    assert_eq!(
        {
            let moved = switch_map::to_crate(&es, NID);
            let net = switch_map::mapped_domain(&moved, NID);
            Schedule::new(moved, net).check()
        },
        moved
    );
}

/// 3.4 rule 6 (the draft rules lines 39609-39614, draft Q's):
/// the switch keeps vestRule. `invalidSchedules`' 149th, appended last at
/// draft P (the 150th follows it), is
/// the first chain's rule versions 2 and 3 after entry 0, rule version 3 at
/// vestRule 1, rule version 4's entry (backupDelayMs 15,000), rule version
/// 5's (its TDH keys and fee floors, from the reference), row 6's (P61
/// 1.14), then the switch at rule version 7 raising it to 2: refused for
/// that alone, at entry 6. As
/// vectors.py's section3 checks beside it,
/// the same switch keeping vestRule 1, and the first chain's plan, vestRule
/// 2 from rule version 3 with the switch keeping it, are valid. Each is
/// checked on the crate's table, row 7, row 8's handle limits, row 9 and
/// the pTDH row before the switch at 11 (`common::switch_map`), the
/// switch's failures at entry 10.
#[test]
fn a_switch_keeps_vest_rule() {
    let x = three();
    let c = &x["invalidSchedules"].as_array().unwrap()[149];
    assert_eq!(s(&c["name"]), "a switch that raises vestRule from 1 to 2: the switch keeps vestRule (3.4 rule 6)");
    let es = entries(&c["entries"]);
    assert_eq!(es.iter().map(|e| e.rule_version).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6, 7]);
    let want = ["entry 6: an entry that changes currencyAsset keeps vestRule (3.6, 7.4)"];
    assert_eq!(strings(&c["failures"]), want);
    // A schedule's failures on the crate's table, and the vectors' words
    // moved to its entries.
    let check = |es: Vec<Entry>| {
        let moved = switch_map::to_crate(&es, NID);
        let net = switch_map::mapped_domain(&moved, NID);
        Schedule::new(moved, net).check()
    };
    let moved = |w: &[&str]| switch_map::failures(&es, &w.iter().map(|f| f.to_string()).collect::<Vec<_>>());
    let at = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1;
    assert_eq!(moved(&want), [format!("entry {at}: an entry that changes currencyAsset keeps vestRule (3.6, 7.4)")]);
    assert_eq!(check(es.clone()), moved(&want));
    // The vestRule each entry sets, 0x090C, or None where it sets none.
    let vest = |e: &Entry| e.params.iter().find(|p| p.0 == 0x090C).map(|p| u16::from_be_bytes([p.1[0], p.1[1]]));
    assert_eq!(es.iter().map(vest).collect::<Vec<_>>(), [None, None, Some(1), None, None, None, Some(2)]);
    // `set(e, v)`: entry e with vestRule v, or with the key dropped, the
    // rule set before it holding the value; its paramsHash recomputed.
    let set = |e: &Entry, v: Option<u16>| {
        let mut params: Vec<Param> = e.params.iter().filter(|p| p.0 != 0x090C).cloned().collect();
        if let Some(v) = v {
            params.push((0x090C, v.to_be_bytes().to_vec()));
            params.sort_by_key(|p| p.0);
        }
        Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms)
    };
    let with = |v3: Option<u16>, v6: Option<u16>| {
        let mut es = es.clone();
        es[2] = set(&es[2], v3);
        es[6] = set(&es[6], v6);
        check(es)
    };
    assert!(with(Some(1), None).is_empty(), "the switch keeping vestRule 1");
    assert!(with(Some(1), Some(1)).is_empty(), "the switch setting the vestRule it keeps");
    assert!(with(Some(2), None).is_empty(), "the first chain's plan: vestRule 2 from rule version 3");
    // Lowering it at the switch breaks rule version 3's own rule first.
    assert_eq!(
        with(Some(2), Some(1)),
        moved(&[
            "entry 6: vestRule never falls (7.4)",
            "entry 6: an entry that changes currencyAsset keeps vestRule (3.6, 7.4)"
        ])
    );
    assert_eq!(with(Some(1), Some(2)), moved(&want));
}

/// 8.2's backup against 3.2 and 3.3 (the reference, vector
/// `"8".proposerBackup.schedules`), on the launch clock after rule
/// version 3's entry: backupDelayMs under rule version 3, unregistered;
/// rule version 4 without it, and the switch at rule version 4, each a
/// registered key without a value; backupDelayMs at blockSendMs, at the
/// boost window's end, and at 15,000 under a window cut to 14,999 ms,
/// each refused by 3.2's rule; rule version 4 at one slot an epoch,
/// refused by the new slotsPerEpoch rule among others; and 0, 501 and
/// 16,999, valid. Each case's bytes are its paramsCe, its failures the
/// vector's, in order.
#[test]
fn the_backup_schedules() {
    let v = vectors();
    let cases = v["8"]["proposerBackup"]["schedules"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    let mut valid = Vec::new();
    for c in cases {
        let name = s(&c["name"]);
        let es = entries(&c["entries"]);
        for (e, ce) in es.iter().zip(c["paramsCe"].as_array().unwrap()) {
            assert_eq!(hex(&chain_tx::params::encode_params(&e.params)), s(ce), "{name}");
        }
        let want = strings(&c["failures"]);
        assert_eq!(Schedule::new(es, NID).check(), want, "{name}");
        if want.is_empty() {
            valid.push(name);
        }
    }
    assert_eq!(valid, ["0, no backup", "501", "16,999"]);
}

/// 3.2's zero divisors (the draft rules lines 38214-38218,
/// and 3.7's list of them, lines 40366-40369 and 40372-40373;
/// `invalidSchedules` 136 to 138 and 142 to 144): a rule set with
/// slotsPerEpoch 0 or slotMs 0 is refused for that alone, before any rule
/// that divides by them, an entry 0's at 00:00 and a later entry's alike,
/// the later entry's even 30 s off a UTC day start or at a wrong
/// activation slot; both at once give slotsPerEpoch's failure, 3.2's
/// first. Each case's failures are the vector's, read from it.
#[test]
fn the_zero_divisors_are_refused_alone() {
    let x = three();
    let cases = x["invalidSchedules"].as_array().unwrap();
    let zero = "entry 1: slotMs is a whole number of seconds, at least 1 s";
    let names = [
        (136, "entry 0 at 00:00 with slotsPerEpoch 0", "entry 0: slotsPerEpoch at least 1"),
        (137, "entry 0 with slotMs 0", "entry 0: slotMs is a whole number of seconds, at least 1 s"),
        (138, "a later entry setting slotMs 0", zero),
        (142, "a slotMs 0 entry 30 s off a UTC day start", zero),
        (143, "a slotMs 0 entry at a wrong activation slot", zero),
        (144, "a later entry setting slotsPerEpoch 0 and slotMs 0", "entry 1: slotsPerEpoch at least 1"),
    ];
    let mut differ = Vec::new();
    for (i, name, alone) in names {
        let c = &cases[i];
        assert_eq!(s(&c["name"]), name);
        let want = strings(&c["failures"]);
        assert_eq!(want, [alone], "{name}: the vector's failures");
        let got = Schedule::new(entries(&c["entries"]), NID).check();
        if got != want {
            differ.push(format!("[{i}] {name}: got {got:?}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// 3.2's entry after a zero divisor (the draft rules
/// lines 38214-38221, `invalidSchedules` 139 to 141, 145 and 148): checked as
/// usual but for the two rules that read the slot before it, its
/// activation slot and maxCandidates against that entry's. Each case's
/// failures are the vector's, read from it. 139 and 140 agree with
/// chain-tx before draft K's split too, minTxRuleVersion being the rule
/// set's here and the activation slot skipped either way; 141, a later
/// entry off a UTC day start, is the one the split decides. 145 and 148
/// follow a slotsPerEpoch 0 entry that keeps slotMs, a slot off and
/// lowering maxCandidates (3.7's list, lines 40373-40375): after
/// slotsPerEpoch 0, each of the two rules `prev_ok` skips has its case,
/// the activation slot (145) and maxCandidates (148).
#[test]
fn the_entry_after_a_zero_slot() {
    let x = three();
    let cases = x["invalidSchedules"].as_array().unwrap();
    let zero = "entry 1: slotMs is a whole number of seconds, at least 1 s";
    let want: [(usize, &str, &[&str]); 5] = [
        (
            139,
            "after a slotMs 0 entry, one breaking minTxRuleVersion",
            &[zero, "entry 2: 1 <= minTxRuleVersion <= ruleVersion"],
        ),
        (140, "after a slotMs 0 entry, one at any activation slot", &[zero]),
        (141, "after a slotMs 0 entry, one 30 s off a UTC day start", &[zero, "entry 2: not at a UTC day boundary"]),
        (145, "after a slotsPerEpoch 0 entry, one a slot off", &["entry 1: slotsPerEpoch at least 1"]),
        (148, "after a slotsPerEpoch 0 entry, one lowering maxCandidates", &["entry 1: slotsPerEpoch at least 1"]),
    ];
    let mut differ = Vec::new();
    for (i, name, failures) in want {
        let c = &cases[i];
        assert_eq!(s(&c["name"]), name);
        let from_vector = strings(&c["failures"]);
        assert_eq!(from_vector, failures, "{name}: the vector's failures");
        let got = Schedule::new(entries(&c["entries"]), NID).check();
        if got != from_vector {
            differ.push(format!("[{i}] {name}: got {got:?}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// 3.4's missing key (the draft rules lines 39631-39636, and
/// 3.7's list, lines 40375-40377; `invalidSchedules` 146 and 147): entry 0
/// without faultWindowDays or slotMs is refused for that alone, and entry
/// 1, setting it a slot off, meets no rule that reads entry 0's values.
/// Before draft M chain-tx gave entry 1's activation slot too, against
/// entry 0's slot length from rule version 1's definitions. Each case's
/// failures are the vector's, read from it.
#[test]
fn a_missing_key_is_refused_alone() {
    let x = three();
    let cases = x["invalidSchedules"].as_array().unwrap();
    let mut differ = Vec::new();
    for (i, key) in [(146, "faultWindowDays"), (147, "slotMs")] {
        let c = &cases[i];
        let name = format!("entry 0 without {key}, then an entry setting it");
        assert_eq!(s(&c["name"]), name);
        let want = strings(&c["failures"]);
        assert_eq!(want, ["entry 0: 1 registered keys without a value"], "{name}: the vector's failures");
        let got = Schedule::new(entries(&c["entries"]), NID).check();
        if got != want {
            differ.push(format!("[{i}] {name}: got {got:?}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// 3.2's seats rule at its edge (vector `seatsEdge`):
/// a later entry raising maxRosterKeys to 14,920 at the launch clock, 1,865
/// seats, is valid, its largest description at most 16 parts and its
/// largest bundle at most 64 chunks; 14,921 is `invalidSchedules`' case.
#[test]
fn the_seats_edge() {
    let x = three()["seatsEdge"].clone();
    let es = entries(&x["entries"]);
    assert_eq!(es.len(), 2);
    for (e, ce) in es.iter().zip(x["paramsCe"].as_array().unwrap()) {
        assert_eq!(hex(&chain_tx::params::encode_params(&e.params)), s(ce));
    }
    let sched = Schedule::new(es.clone(), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let r = sched.rules_at(es[1].activation_slot).unwrap();
    assert_eq!(u64::from(r.max_roster_keys), n(&x["maxRosterKeys"]));
    assert_eq!(r.seats(), n(&x["seats"]));
    assert_eq!(r.largest_description_bytes(), 65_259);
    assert!(r.largest_description_bytes() <= 16 * 4_080);
    assert_eq!(r.largest_bundle_bytes(), 384_566);
    assert!(r.largest_bundle_bytes() <= 64 * 16_384);
    // One key more is one seat more, and a description 14 bytes past 16
    // parts.
    let mut past = r.clone();
    past.max_roster_keys += 1;
    assert_eq!((past.seats(), past.largest_description_bytes()), (1_866, 65_294));
    assert_eq!(past.faults(), ["8.5's largest description within 16 parts and its largest bundle within 64 chunks"]);
}

/// 3.2's bound on maxValidatorKeysPerAccount at its edge (vector
/// `validatorKeysEdge`): a later entry setting it to 63
/// is valid, here as at the pin. KNOWN DIVERGENCE, pin ahead of code: the
/// pin refuses 64 (four days' AUTH adds in the key list's 8-bit count,
/// 8.1); 0.31.2's code and Lean model keep 1 to 64, so 64 passes here and
/// 65 is refused. No chain effect: the value is 16 and only built rows set
/// it. 63 comes with rule version 12's composition and the Lean model.
#[test]
fn the_validator_keys_edge() {
    let x = three()["validatorKeysEdge"].clone();
    let es = entries(&x["entries"]);
    assert_eq!(es.len(), 2);
    for (e, ce) in es.iter().zip(x["paramsCe"].as_array().unwrap()) {
        assert_eq!(hex(&chain_tx::params::encode_params(&e.params)), s(ce));
    }
    let sched = Schedule::new(es.clone(), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let r = sched.rules_at(es[1].activation_slot).unwrap();
    assert_eq!(u64::from(r.max_validator_keys_per_account), n(&x["maxValidatorKeysPerAccount"]));
    let at = |k: u16| {
        let mut x = r.clone();
        x.max_validator_keys_per_account = k;
        x.faults().into_iter().filter(|f| f.starts_with("maxValidatorKeysPerAccount")).collect::<Vec<_>>()
    };
    assert_eq!(at(64), Vec::<String>::new(), "the known divergence: the pin refuses 64, 0.31.2 keeps it");
    assert_eq!(at(65), ["maxValidatorKeysPerAccount from 1 to 64, an authorization's CE key list (8.1)"]);
}

/// Rule version 11's escrow bound (vector `rv11WalletFits`, the network
/// draft U): escrowEndRetries 9 passes and 10 fails, on a rule set that
/// opens escrow with its entry's other values.
#[test]
fn rule_version_11s_escrow_end_retries() {
    let x = three();
    let cases = x["rv11WalletFits"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let mut r = chain_tx::escrow::opened(chain_tx::rules::Rules::v1(NID), true);
        r.escrow_end_retries = n(&c["escrowEndRetries"]) as u8;
        let has = |k: u16| chain_tx::params::KEYS_ESCROW.contains(&k);
        let want: Vec<String> = c["failures"].as_array().unwrap().iter().map(|f| s(f).to_string()).collect();
        assert_eq!(chain_tx::escrow::key_faults(&r, &has), want, "escrowEndRetries {}", r.escrow_end_retries);
    }
}

/// 3.2's floors every entry keeps (vector `entryFloors`, the network
/// draft V): randaoKeepMs at least 7 days from rule version 1, rule set
/// L's included, and from rule version 10, where native membership runs
/// PROPOSAL_CREATE, maxTxWork at least 4,968,728 + 19,156 x
/// stateRuPerByte. Each case's floor faults are exactly its failures, in
/// the reference's order: the approve floor, among the rule set's
/// `faults` where rule version 10 shipped it, then `entry_floor_faults`'
/// randao floor, which the schedule holds at each entry.
#[test]
fn the_entry_floors() {
    let x = three();
    let cases = x["entryFloors"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let approve = "maxTxWork at least 4,968,728";
    for c in cases {
        let name = s(&c["name"]);
        let v = u32::try_from(n(&c["ruleVersion"])).unwrap();
        let mut r = if name.ends_with("rule set L") {
            chain_tx::rules::Rules::with_later_ops(NID)
        } else {
            let mut r = chain_tx::rules::Rules { version: v, ..chain_tx::rules::Rules::v1(NID) };
            r.define(chain_tx::versions::definition(v).expect("a row of the table"));
            r
        };
        r.max_tx_work = n(&c["maxTxWork"]);
        r.state_ru_per_byte = u32::try_from(n(&c["stateRuPerByte"])).unwrap();
        r.randao_keep_ms = n(&c["randaoKeepMs"]);
        assert_eq!(r.native_membership(), c["nativeMembership"].as_bool().unwrap(), "{name}");
        let mut got: Vec<String> = r.faults().into_iter().filter(|f| f.starts_with(approve)).collect();
        assert!(r.faults().iter().all(|f| !f.starts_with("randaoKeepMs at least 604,800,000")), "{name}");
        got.extend(r.entry_floor_faults());
        let want: Vec<String> = c["failures"].as_array().unwrap().iter().map(|f| s(f).to_string()).collect();
        assert_eq!(got, want, "{name}");
    }
}

fn list(bytes: &Value) -> Vec<ListItem> {
    decode_list_schedule(&unhex(s(bytes)).unwrap()).unwrap()
}

/// The release list's 23 cases: the release's leaves, the list's bytes
/// both ways, and what the node takes, or the reasons it ignores the list
/// whole, against the earlier lists it verified and its release, whose
/// entries a list may prune (3.3).
#[test]
fn release_lists() {
    let x = three();
    let cases = x["releaseList"].as_array().unwrap();
    // At draft C the 24th: rule set L's entry 0 as a list entry, refused.
    assert_eq!(cases.len(), 24);
    let (mut taken_some, mut whole, mut switch_round) = (0, 0, 0);
    for c in cases {
        let name = s(&c["name"]);
        let release = entries(&c["releaseEntries"]);
        let leaves: Vec<String> = release.iter().map(|e| hex(&e.leaf())).collect();
        assert_eq!(leaves, strings(&c["releaseLeaves"]), "{name}");
        let items: Vec<ListItem> = c["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|it| {
                let e = entry(&it["entry"]);
                assert_eq!(hex(&e.leaf()), s(&it["leaf"]), "{name}");
                ListItem { entry: e, announced_ms: n(&it["announcedMs"]) }
            })
            .collect();
        assert_eq!(hex(&encode_list_schedule(&items).unwrap()), s(&c["listSchedule"]), "{name}");
        assert_eq!(list(&c["listSchedule"]), items, "{name}");
        let earlier: Vec<(u64, Vec<ListItem>)> = c["earlierLists"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| (n(&l["publishedMs"]), list(&l["listSchedule"])))
            .collect();
        let published = n(&c["listPublishedMs"]);
        let history = check_list_history_pruned(&earlier, &items, &release);
        let got = if history.is_empty() { take_list(&release, &items, published, NID) } else { Err(history) };
        match (got, c.get("refusedWhole")) {
            (Err(why), Some(want)) => {
                whole += 1;
                assert_eq!(why, strings(want), "{name}");
            }
            (Ok((taken, failures)), None) => {
                let leaves: Vec<String> = taken.iter().map(|e| hex(&e.leaf())).collect();
                assert_eq!(leaves, strings(&c["takenLeaves"]), "{name}");
                let want: Vec<Vec<String>> = c["itemFailures"].as_array().unwrap().iter().map(strings).collect();
                if items[0].entry.rule_version == 2 {
                    switch_round += 1;
                }
                assert_eq!(failures, want, "{name}");
                taken_some += usize::from(!taken.is_empty());
            }
            (got, want) => panic!("{name}: {got:?} against {want:?}"),
        }
    }
    assert_eq!(switch_round, 2, "the items of rule version 2");
    assert_eq!((taken_some, whole), (6, 4));
}

/// 5.9's v1Log runs under rule version 1's entry 0 (81 keys) and an entry
/// from day N0 + 1 setting systemChunkItems 2: the schedule a node builds
/// from them checks clean, entry 0's rule set is `Rules::v1`, and the
/// second entry changes that one value.
#[test]
fn the_v1_logs_schedule() {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let es = entries(&v["5"]["v1Log"]["entries"]);
    assert_eq!((es.len(), es[0].params.len()), (2, 81));
    let sched = Schedule::new(es, NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    assert_eq!(sched.rules(0), Some(&chain_tx::Rules::v1(NID)));
    let two = sched.rules(1).unwrap();
    assert_eq!(two.system_chunk_items, 2);
    assert_eq!(*two, chain_tx::Rules { system_chunk_items: 2, ..chain_tx::Rules::v1(NID) });
}

/// 3.3, 3.5 and 7.2's `midDayGenesis`, its schedule:
/// rule version 1's entry 0 at 12:00 of day N0 passes 3.3 and is the
/// genesis schedule file's one entry. Day N0 has 1,440 slots, from T0, and
/// day N0 + 1 2,880; the first block comes 3 hours after T0, the fix of
/// N0 + 1 at 22:00 of N0, and each block's time, epoch and day are the
/// clock's. Day N0's settle starts over its 1,440 slots.
#[test]
fn mid_day_genesis_schedule() {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let m = &v["5"]["midDayGenesis"];
    const DAY: u64 = 86_400_000;
    let e0 = entry(&m["entry0"]);
    let t0 = n(&m["t0"]);
    assert_eq!((e0.activation_time_ms, e0.activation_slot, t0 % DAY), (t0, 0, 12 * 3_600_000));
    let sched = Schedule::new(vec![e0.clone()], NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let n0 = t0 / DAY;
    assert_eq!((sched.slot_start_ms(0), sched.cycle_day(0)), (Some(t0), Some(n0)));
    assert_eq!(sched.slot_at_ms(n0 * DAY), None, "no slot before T0");
    // A day's slots from the later of its start and T0 (7.2).
    let day_slots = |d: u64| sched.slot_at_ms((d + 1) * DAY).unwrap() - sched.slot_at_ms((d * DAY).max(t0)).unwrap();
    assert_eq!((day_slots(n0), day_slots(n0 + 1)), (n(&m["daySlots"]["N0"]), n(&m["daySlots"]["N0 + 1"])));
    assert_eq!((day_slots(n0), day_slots(n0 + 1)), (1_440, 2_880));
    let first = &m["firstBlock"];
    assert_eq!(sched.slot_start_ms(n(&first["slot"])), Some(n(&first["timeMs"])));
    assert_eq!(n(&first["timeMs"]), t0 + 3 * 3_600_000);
    assert_eq!(n(&first["emptySlotsBefore"]), n(&first["slot"]) - 1);
    let r = sched.rules_at(0).unwrap();
    assert_eq!(sched.slot_start_ms(n(&m["fixSlot"])), Some(n0 * DAY + u64::from(r.roster_fix_ms)), "22:00 of N0");
    let blocks = m["blocks"].as_array().unwrap();
    assert_eq!(blocks.len(), 5);
    for b in blocks {
        let slot = n(&b["slot"]);
        assert_eq!(sched.slot_start_ms(slot), Some(n(&b["timeMs"])), "slot {slot}");
        assert_eq!(sched.epoch(slot), Some(n(&b["epoch"])), "slot {slot}");
        assert_eq!(sched.cycle_day(slot), Some(n(&b["cycleDay"])), "slot {slot}");
    }
    let settle = &blocks[4]["settleStart"];
    assert_eq!((n(&settle["day"]), n(&settle["slots"])), (n0, day_slots(n0)));
    // The genesis schedule file holds entry 0 alone.
    let files = &m["anchor"]["genesisFiles"];
    assert_eq!(hex(&encode_schedule_file(&[e0]).unwrap()), s(&files["schedule"]));
    assert_eq!(
        hex(&chain_tx::hash::keccak256(&unhex(s(&files["schedule"])).unwrap())),
        s(&m["anchor"]["genesisFileHashes"]["schedule"])
    );
}

// ------------------------------------------------- rule version 3's rules

/// 8.2's proposer window against 3.2 and 3.4 (the reference,
/// the draft rules; vector `"8".proposerLiveness.schedules`,
/// the reference's `vectors_liveness.schedules_case`): on entry 0's values,
/// rule version 2 from N0 + 1 and rule version 3's entry (`"3".ruleV3Entry`)
/// from N0 + 2, each case's later entries. proposerWindowEpochs 64 is
/// valid, 65 refused; the window over a day (slotsPerEpoch 48 with 64)
/// refused; voteInclusionEpochs falling while proposerWindowEpochs is 4
/// refused, and as it goes to 0 valid. Each case's failures are the
/// vector's.
#[test]
fn the_proposer_windows_schedules() {
    let v = vectors();
    let cases = v["8"]["proposerLiveness"]["schedules"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    // The base is rule version 1's values (entry 0 the spec's own).
    let v1 = chain_tx::rules::Rules::v1(NID);
    let e0 = &common::liveness_entries(&v, &cases[0])[0];
    assert_eq!((&e0.params, e0.activation_time_ms), (&v1.params(), u64::from(v1.issuance_start_day) * common::DAY_MS));
    let mut valid = 0;
    for c in cases {
        let name = s(&c["name"]);
        let es = common::liveness_entries(&v, c);
        let want = strings(&c["failures"]);
        assert_eq!(c["valid"].as_bool(), Some(want.is_empty()), "{name}");
        assert_eq!(Schedule::new(es, NID).check(), want, "{name}");
        valid += usize::from(want.is_empty());
    }
    assert_eq!(valid, 2);
}

/// 7.4's linear vesting against 3.2 and 3.4 (the reference,
/// the draft rules; vector `"7".linearVesting.schedules`):
/// rule version 3's entry after rule version 2, valid, and seven refused:
/// an entry back to vestRule 1; vestRule 3; the entry at vestDivisor 91 and
/// at 120; vestDivisor 90 to 60 under vestRule 2; the entry at
/// offRosterWorkBps 1,350, whose walk takes 13,068 accounts a day against
/// 13,796 keys; and maxRosterKeys 14,407 at systemWorkBps 1,100 with
/// offRosterWorkBps 1,350, 14,375 a day. Each refused case's bytes are its
/// paramsCe, and every case's failures the vector's.
#[test]
fn the_linear_vestings_schedules() {
    let v = vectors();
    let x = &v["7"]["linearVesting"]["schedules"];
    let valid = Schedule::new(entries(&x["valid"]["entries"]), NID);
    assert_eq!(valid.check(), Vec::<String>::new());
    let last = valid.rules_at(valid.entries().last().unwrap().activation_slot).unwrap();
    assert_eq!((last.version, last.vest_rule, last.vest_divisor, last.off_roster_work_bps), (3, 2, 90, 2_000));
    let cases = x["invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = s(&c["name"]);
        let es = entries(&c["entries"]);
        for (e, ce) in es.iter().zip(c["paramsCe"].as_array().unwrap()) {
            assert_eq!(hex(&chain_tx::params::encode_params(&e.params)), s(ce), "{name}");
        }
        let want = strings(&c["failures"]);
        assert!(!want.is_empty(), "{name}");
        assert_eq!(Schedule::new(es, NID).check(), want, "{name}");
    }
}
