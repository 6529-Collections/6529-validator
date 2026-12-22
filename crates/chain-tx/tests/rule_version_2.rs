//! Rule version 2 itself (CHAIN-SPEC 3.2, 3.3, 3.6 and 8.1 in
//! draft A): rule version 1's keys and operations with 8.1's join rules,
//! which run from rule version 2 while the currency is $fake6529, and the
//! switch to $6529 after them, at rule version 3 as grantJoin's vectors
//! have it under rule set L (`GRANT_JOIN_SWITCH_RULE_VERSION`; the first
//! chain's is rule version 4, after rule version 3's
//! keys, which rule set L doesn't register).
//!
//! The schedule is `grantJoin`'s gate world (the reference's `gj_sched`
//! with the switch), on section 8's log clock (four 6-hour slots a day):
//! - entry 0 at rule version 1 from T0, the start of day N0;
//! - entry 1 at rule version 2 from N0 + 1, slot 4, with no params: it
//!   raises the rule version and changes no value;
//! - entry 2, the switch, at rule version 3 from N0 + 2, slot 8:
//!   minTxRuleVersion 3, issuanceStartDay N0 + 2 and currencyAsset $6529.
//!
//! It is valid, and the join rules' gate (`Rules::grant_join_open`) is
//! closed at slot 1, open from slot 4 and closed again from the switch,
//! at the slots and rule version `grantJoin.gate` gives. Kinds 2 and 3
//! there fail 0x2C10 AUTH_KIND, the gate's code. Across the switch, 3.6:
//! from its first slot a transaction signed at rule version 2 (V) or
//! below fails 0x0108 at step 4, and before it one signed at 3 (V + 1)
//! fails the same way. `seatAfterSwitch`'s schedule, the switch at N0 + 4
//! under a 30-hour lease, puts its fix slot at rule version 3 with the gate
//! closed.

use chain_tx::codes::{self, Reject};
use chain_tx::consensus::decode_auth_item;
use chain_tx::envelope::admit;
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::params::{Param, CURRENCY_ASSET};
use chain_tx::rules::{GRANT_JOIN_SWITCH_RULE_VERSION, JOIN_RULE_VERSION};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::{Rules, TxHeader};
use serde_json::Value;

mod common;

use common::v1::{signed, transfer, wallet_header};

/// Day N0, the vectors' genesis day, and its start.
const N0: u64 = 20_769;
const DAY: u64 = 86_400_000;
const T0: u64 = N0 * DAY;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// Section 8's log rules (8.8) on the vectors' network: rule set L at
/// rule version 1 with the log clock's values, `lease_ms` given.
fn log_rules(v: &Value, lease_ms: u64) -> Rules {
    let r = &v["8"]["logRules"];
    let mut rules = Rules::with_later_ops(NETWORK_ID_VALIDATOR_2);
    rules.slot_ms = n(&r["slotMs"]) as u32;
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]) as u16;
    rules.committee_cap = n(&r["committeeCap"]) as u16;
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]) as u16;
    rules.max_roster_keys = n(&r["maxRosterKeys"]) as u16;
    rules.roster_fix_ms = n(&r["rosterFixMs"]) as u32;
    rules.lease_ms = lease_ms;
    rules
}

/// The reference's `gj_sched` with the switch: entry 0 at rule version 1,
/// entry 1 at rule version 2 from N0 + 1, the switch at rule version 3 from
/// `switch_day`.
fn gate_schedule(rules: &Rules, switch_day: u64) -> Schedule {
    let spd = DAY / u64::from(rules.slot_ms);
    let mut switched = rules.clone();
    switched.min_tx_rule_version = GRANT_JOIN_SWITCH_RULE_VERSION;
    switched.issuance_start_day = switch_day as u32;
    switched.currency_asset = ids::asset_6529();
    let switch: Vec<Param> =
        [0x0601, 0x0902, CURRENCY_ASSET].iter().map(|k| (*k, switched.param(*k).unwrap())).collect();
    let entries = vec![
        Entry::new(1, rules.params(), 0, T0),
        Entry::new(JOIN_RULE_VERSION, vec![], spd, T0 + DAY),
        Entry::new(GRANT_JOIN_SWITCH_RULE_VERSION, switch, (switch_day - N0) * spd, switch_day * DAY),
    ];
    Schedule::new_l(entries, NETWORK_ID_VALIDATOR_2)
}

#[test]
fn rule_version_2_then_the_switch_at_3() {
    let v = vectors();
    let rules = log_rules(&v, 7 * DAY);
    let s = gate_schedule(&rules, N0 + 2);
    assert_eq!(s.check(), Vec::<String>::new(), "rule version 2, then the switch at 3");
    let at = |slot: u64| s.rules_at(slot).unwrap();
    // Rule version 2 keeps rule version 1's values: the entry changes none.
    assert_eq!(*at(4), Rules { version: 2, ..at(3).clone() });
    assert_eq!((at(4).min_tx_rule_version, at(4).currency_asset), (1, ids::asset_fake6529()));
    // The gate: closed under rule version 1, open from rule version 2 on
    // $fake6529, closed from the switch.
    let gate: Vec<(u64, u32, bool)> = (0..12).map(|x| (x, at(x).version, at(x).grant_join_open())).collect();
    let want: Vec<(u64, u32, bool)> = (0..12).map(|x| (x, [1, 2, 3][x as usize / 4], (4..8).contains(&x))).collect();
    assert_eq!(gate, want);
    // grantJoin.gate's slots and codes: kinds 2 and 3 fail 0x2C10 at rule
    // version 1 and after the switch, at rule version 3.
    let g = &v["8"]["grantJoin"]["gate"];
    let (before, after) = (&g["ruleVersion1"], &g["afterSwitch"]);
    assert!(!at(n(&before["slot"])).grant_join_open());
    assert_eq!(at(n(&before["slot"])).version, 1);
    assert_eq!(at(n(&after["slot"])).version, n(&after["ruleVersion"]) as u32);
    assert!(!at(n(&after["slot"])).grant_join_open());
    for (case, kind) in [(before, "kind2"), (before, "kind3"), (after, "kind2"), (after, "kind3")] {
        let head: u16 = if kind == "kind2" { 2 } else { 3 };
        let got = decode_auth_item(&head.to_be_bytes()).unwrap_err();
        let want = &case[kind];
        assert_eq!((got.code, got.detail), (n(&want["code"]) as u16, n(&want["detail"]) as u32), "{kind}");
        assert_eq!(got, Reject::new(codes::AUTH_KIND));
    }
}

#[test]
fn a_transaction_across_the_switch() {
    // 3.6: the switch raises minTxRuleVersion to its own rule version, 3.
    // From its first slot a transaction signed at 2 (V) or below fails
    // 0x0108 at step 4, header field 1; before it one signed at 3 does.
    let v = vectors();
    let s = gate_schedule(&log_rules(&v, 7 * DAY), N0 + 2);
    let (before, from) = (s.rules_at(7).unwrap(), s.rules_at(8).unwrap());
    let refused = Err(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1));
    let at = |version: u32| signed(TxHeader { rule_version: version, ..wallet_header() }, &transfer());
    for version in [1, 2] {
        assert_eq!(admit(&at(version), from), refused, "signed at {version}, from the switch");
        assert_ne!(admit(&at(version), before), refused, "signed at {version}, before it");
    }
    assert_eq!(admit(&at(3), before), refused, "signed at 3, before the switch");
    assert_ne!(admit(&at(3), from), refused, "signed at 3, from the switch");
    assert_eq!(admit(&at(4), from), refused, "above the rule version in force");
    assert_eq!((before.accepts_rule_version(2), from.accepts_rule_version(2)), (true, false));
}

#[test]
fn the_seat_after_the_switchs_schedule() {
    // seatAfterSwitch: rule version 2 from N0 + 1 and the switch at rule
    // version 3 from N0 + 4, on a 30-hour lease. Its fix slot is N0 + 4's
    // 12:00, the fix of N0 + 5, at rule version 3 on $6529, where the join
    // rules no longer run.
    let v = vectors();
    let x = &v["8"]["grantJoin"]["seatAfterSwitch"];
    let s = gate_schedule(&log_rules(&v, 30 * 3_600_000), n(&x["switchDay"]));
    assert_eq!(s.check(), Vec::<String>::new());
    let slot = n(&x["fixSlot"]);
    let r = s.rules_at(slot).unwrap();
    assert_eq!(r.version, n(&x["ruleVersion"]) as u32);
    assert_eq!((r.currency_asset, r.grant_join_open()), (ids::asset_6529(), false));
    assert_eq!(s.cycle_day(slot).map(|d| d + 1), Some(n(&x["fixDay"])), "the fix of the next day");
    assert_eq!(s.slot_start_ms(slot).map(|t| t % DAY), Some(u64::from(r.roster_fix_ms)), "at rosterFixMs");
    assert_eq!(s.cycle_day(slot), Some(n(&x["switchDay"])));
}
