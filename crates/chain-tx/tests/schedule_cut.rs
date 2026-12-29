//! A release's own schedule entries (P61 3.3): the placeholder an entry
//! holds until the owner gives its day, the entry builder for rule
//! versions 2 to 5 (`rule_entry`), the schedule a node runs from its
//! release's entries and the list's (`node_schedule`), and the cut's check
//! of a release's ScheduleFile (`check_cut`). A placeholder never
//! activates and never ships: `node_schedule` and `check_cut` refuse it by
//! its index, with `placeholder_fault`'s words.

use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{
    check_cut, encode_schedule_file, is_placeholder, node_schedule, placeholder_fault, rule_entry, rule_v5_fee_params,
    rule_v5_params, Entry, Schedule, NOT_GENESIS, NO_ENTRY_0, PLACEHOLDER, RULE_V3_ENTRY, RULE_V4_ENTRY, RULE_V5_ENTRY,
};

const NID: [u8; 32] = [5; 32];

/// Entry 0 at its day's start, rule version 1's values.
fn e0() -> Entry {
    let r = Rules::v1(NID);
    Entry::new(1, r.params(), 0, u64::from(r.issuance_start_day) * DAY_MS)
}

/// Entry 0's day.
fn d0() -> u32 {
    Rules::v1(NID).issuance_start_day
}

/// Slots a day at rule version 1's clock.
fn spd() -> u64 {
    DAY_MS / u64::from(Rules::v1(NID).slot_ms)
}

fn sched(entries: &[Entry]) -> Schedule {
    Schedule::new(entries.to_vec(), NID)
}

/// Rule version 2's entry the day after entry 0's.
fn e2() -> Entry {
    rule_entry(&sched(&[e0()]), 2, Some(d0() + 1)).unwrap()
}

#[test]
fn a_placeholder_is_its_slot_or_its_time() {
    assert_eq!(PLACEHOLDER, u64::MAX);
    let at = |slot, ms| Entry::new(2, vec![], slot, ms);
    assert!(is_placeholder(&at(PLACEHOLDER, PLACEHOLDER)));
    assert!(is_placeholder(&at(PLACEHOLDER, DAY_MS)) && is_placeholder(&at(5, PLACEHOLDER)));
    assert!(!is_placeholder(&at(5, DAY_MS)));
    assert_eq!(placeholder_fault(3), "entry 3: a placeholder (no activation day given)");
}

#[test]
fn rule_version_2s_entry() {
    // No params, at the day's start, its slot the last entry's plus the
    // day's slots, and the schedule with it valid.
    let e = e2();
    assert_eq!(e, Entry::new(2, vec![], spd(), u64::from(d0() + 1) * DAY_MS));
    let s = sched(&[e0(), e.clone()]);
    assert_eq!(s.check(), Vec::<String>::new());
    assert_eq!(s.rules_at(spd()).unwrap().version, 2);
    assert_eq!(s.rules_at(spd() - 1).unwrap().version, 1);
    // Several days on: the slot counts every slot since entry 0.
    let later = rule_entry(&sched(&[e0()]), 2, Some(d0() + 40)).unwrap();
    assert_eq!((later.activation_slot, later.activation_time_ms), (40 * spd(), u64::from(d0() + 40) * DAY_MS));
}

#[test]
fn the_slot_is_the_last_entrys_clock() {
    // A value entry the day after entry 0 changes slotMs to 24,000 (3,600
    // slots a day, as the vectors' value entries do): rule version 2's entry
    // two days later counts that entry's slots from its own, at the slot
    // the schedule's clock gives its time, and the schedule passes `check`.
    let fast = Entry::new(1, vec![(0x0101, 24_000u32.to_be_bytes().to_vec())], spd(), u64::from(d0() + 1) * DAY_MS);
    let before = sched(&[e0(), fast.clone()]);
    assert_eq!(before.check(), Vec::<String>::new());
    let e = rule_entry(&before, 2, Some(d0() + 3)).unwrap();
    let ms = u64::from(d0() + 3) * DAY_MS;
    assert_eq!(e.activation_slot, spd() + 2 * 3_600);
    assert_eq!(Some(e.activation_slot), before.slot_at_ms(ms));
    assert_eq!(sched(&[e0(), fast, e]).check(), Vec::<String>::new());
    // A day that starts off the last entry's slots. 3.2 holds an epoch to
    // divide a day, so a valid schedule never has one; an entry 0 started
    // 15 s into its day does.
    let r = Rules::v1(NID);
    let off = Entry::new(1, r.params(), 0, u64::from(r.issuance_start_day) * DAY_MS + 15_000);
    let err = rule_entry(&sched(&[off]), 2, Some(d0() + 1)).unwrap_err();
    assert!(err.contains("does not start at one of entry 0's slots"), "{err}");
}

/// The spec's vectors.
fn vectors() -> serde_json::Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn rule_version_3s_entry() {
    // RULE_V3_ENTRY is the vectors' `"3".ruleV3Entry`, key for key and
    // value for value, each a uint16, keys ascending.
    let v = vectors();
    let want = v["3"]["ruleV3Entry"].as_object().unwrap();
    assert_eq!(want.len(), RULE_V3_ENTRY.len());
    for (key, value) in RULE_V3_ENTRY {
        let (name, _) = chain_tx::params::key_name_type(key).unwrap_or_else(|| panic!("0x{key:04X}"));
        assert_eq!(want[&name].as_u64(), Some(u64::from(value)), "{name}");
    }
    assert!(RULE_V3_ENTRY.windows(2).all(|w| w[0].0 < w[1].0));
    // Built after rule version 2's entry, at its day's start and slot.
    let e = rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 3)).unwrap();
    let params: Vec<(u16, Vec<u8>)> = RULE_V3_ENTRY.iter().map(|(k, x)| (*k, x.to_be_bytes().to_vec())).collect();
    assert_eq!(e.params, params);
    assert_eq!((e.rule_version, e.activation_slot, e.activation_time_ms), (3, 3 * spd(), u64::from(d0() + 3) * DAY_MS));
    // The schedule with it is valid, and node_schedule and check_cut take
    // it: both of rule version 3's guards went with their code (M3, M4b).
    let es = [e0(), e2(), e.clone()];
    let s = sched(&es);
    let r = s.rules_at(e.activation_slot).unwrap();
    assert_eq!(
        (r.version, r.proposer_window_epochs, r.vest_rule, r.vest_divisor, r.off_roster_work_bps),
        (3, 4, 2, 90, 2_000)
    );
    assert_eq!(s.check(), Vec::<String>::new());
    assert_eq!(node_schedule(&es, &[], &e0(), NID).map(|n| n.entries().len()), Ok(3));
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(check_cut(&file, None, &e0(), NID), Vec::<String>::new());
}

#[test]
fn rule_version_4s_entry() {
    // RULE_V4_ENTRY is the vectors' `"3".ruleV4Entry`: backupDelayMs
    // 15,000, a uint32, the backup maker's time (8.2).
    let v = vectors();
    let want = v["3"]["ruleV4Entry"].as_object().unwrap();
    assert_eq!(want.len(), RULE_V4_ENTRY.len());
    for (key, value) in RULE_V4_ENTRY {
        let (name, _) = chain_tx::params::key_name_type(key).unwrap_or_else(|| panic!("0x{key:04X}"));
        assert_eq!(want[&name].as_u64(), Some(u64::from(value)), "{name}");
    }
    // Built after rule version 3's entry, at its day's start and slot; the
    // schedule with it valid, and node_schedule and check_cut take it.
    let e3 = rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 2)).unwrap();
    let e4 = rule_entry(&sched(&[e0(), e2(), e3.clone()]), 4, Some(d0() + 3)).unwrap();
    let params: Vec<(u16, Vec<u8>)> = RULE_V4_ENTRY.iter().map(|(k, x)| (*k, x.to_be_bytes().to_vec())).collect();
    assert_eq!(e4.params, params);
    assert_eq!(
        (e4.rule_version, e4.activation_slot, e4.activation_time_ms),
        (4, 3 * spd(), u64::from(d0() + 3) * DAY_MS)
    );
    let es = [e0(), e2(), e3, e4.clone()];
    let s = sched(&es);
    assert_eq!(s.check(), Vec::<String>::new());
    let r = s.rules_at(e4.activation_slot).unwrap();
    assert_eq!((r.version, r.backup_delay()), (4, 15_000));
    assert_eq!(s.rules_at(e4.activation_slot - 1).unwrap().backup_delay(), 0);
    assert_eq!(node_schedule(&es, &[], &e0(), NID).map(|n| n.entries().len()), Ok(4));
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(check_cut(&file, None, &e0(), NID), Vec::<String>::new());
}

/// Rule version 5's entry (8.10; the one-chain design 2.3): tdhApplyFromMs
/// 0 and the six keys of `KEYS_V5` at RULE_V5_ENTRY's values, each at its
/// key's width, with its fee floors (`rule_v5_fee_params`), keys
/// ascending. Built after rule version 4's entry as `schedule-cut --set
/// rv5=<day>` builds it; the schedule with it valid, node_schedule and
/// check_cut take it, and its rule set reads tdhAgreeMode 1 from its slot
/// and 0 before.
#[test]
fn rule_version_5s_entry() {
    use chain_tx::params::{key_type, KEYS_V5};
    assert_eq!(
        RULE_V5_ENTRY,
        [(0x0A01, 0), (0x0A04, 1), (0x0A05, 7), (0x0A06, 2), (0x0A07, 4_096), (0x0A08, 3), (0x0A09, 4)]
    );
    assert_eq!(RULE_V5_ENTRY[1..].iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_V5);
    let p = rule_v5_params();
    assert!(p.windows(2).all(|w| w[0].0 < w[1].0), "keys strictly ascending");
    for (key, value) in RULE_V5_ENTRY {
        let got = &p.iter().find(|(k, _)| *k == key).unwrap().1;
        let width = key_type(key).unwrap().width();
        assert_eq!(got.len(), width, "0x{key:04X}");
        assert_eq!(got.iter().fold(0u64, |a, b| a << 8 | u64::from(*b)), value, "0x{key:04X}");
    }
    // Everything else the entry carries is its fee floors, fee
    // resources alone.
    let fees: Vec<_> = p.iter().filter(|(k, _)| !RULE_V5_ENTRY.iter().any(|(r, _)| r == k)).cloned().collect();
    assert_eq!(fees, rule_v5_fee_params());
    assert!(fees.iter().all(|(k, _)| (0x0711..=0x0712).contains(k)), "{fees:?}");
    let e3 = rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 2)).unwrap();
    let e4 = rule_entry(&sched(&[e0(), e2(), e3.clone()]), 4, Some(d0() + 3)).unwrap();
    let e5 = rule_entry(&sched(&[e0(), e2(), e3.clone(), e4.clone()]), 5, Some(d0() + 4)).unwrap();
    assert_eq!(e5.params, p);
    assert_eq!(
        (e5.rule_version, e5.activation_slot, e5.activation_time_ms),
        (5, 4 * spd(), u64::from(d0() + 4) * DAY_MS)
    );
    let es = [e0(), e2(), e3, e4, e5.clone()];
    let s = sched(&es);
    assert_eq!(s.check(), Vec::<String>::new());
    let r = s.rules_at(e5.activation_slot).unwrap();
    assert_eq!((r.version, r.tdh_agree_mode(), r.tdh_apply_from_ms, r.backup_delay()), (5, 1, 0, 15_000));
    assert_eq!(
        (r.tdh_pending_days(), r.tdh_attest_items_max(), r.tdh_attest_keys_max(), r.tdh_floor()),
        (7, 2, 4_096, (3, 4))
    );
    let before = s.rules_at(e5.activation_slot - 1).unwrap();
    assert_eq!((before.version, before.tdh_agree_mode(), before.tdh_apply_from_ms), (4, 0, 7_200_000));
    assert_eq!(node_schedule(&es, &[], &e0(), NID).map(|n| n.entries().len()), Ok(5));
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(check_cut(&file, None, &e0(), NID), Vec::<String>::new());
    // A placeholder carries the same params.
    let p5 = rule_entry(&sched(&es[..4]), 5, None).unwrap();
    assert!(is_placeholder(&p5) && p5.params == p && p5.rule_version == 5);
}

/// Rule version 5's entry with the fee floors built here, rule version 1's
/// resources at 1.6e12 a byte and 1.6e10 an RU, and checked against the hex
/// in P61 3.2's table: the entry `rule_v5_params` gives, byte for byte, and
/// valid after rule version 4, as a release entry may change a floor (3.3's
/// "only the target and maximum" binds list entries).
#[test]
fn rule_version_5s_entry_with_the_fee_floors() {
    use chain_tx::params::encode_fee_resource;
    use chain_tx::rules::FeeResourceParams;
    let v1 = Rules::v1(NID);
    let floor = |id: u8, min_base_fee: u128| {
        let r = v1.fee_resources.iter().find(|(i, _)| *i == id).unwrap().1;
        (0x0710 + u16::from(id), encode_fee_resource(&FeeResourceParams { min_base_fee, ..r }))
    };
    let fees = [floor(1, 1_600_000_000_000), floor(2, 16_000_000_000)];
    assert_eq!(
        chain_tx::hash::hex(&fees[0].1),
        "0x01000600000000000020000000000000003d90000000000000000000000174876e80000008"
    );
    assert_eq!(
        chain_tx::hash::hex(&fees[1].1),
        "0x02000600000000009896800000000001312d00000000000000000000000003b9aca0000008"
    );
    let mut params: Vec<(u16, Vec<u8>)> =
        rule_v5_params().into_iter().filter(|(k, _)| !(0x0711..=0x0712).contains(k)).collect();
    params.extend(fees);
    params.sort_unstable();
    assert_eq!(params, rule_v5_params());
    let e3 = rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 2)).unwrap();
    let e4 = rule_entry(&sched(&[e0(), e2(), e3.clone()]), 4, Some(d0() + 3)).unwrap();
    let e5 = Entry::new(5, params, 4 * spd(), u64::from(d0() + 4) * DAY_MS);
    let es = [e0(), e2(), e3, e4, e5.clone()];
    let s = sched(&es);
    assert_eq!(s.check(), Vec::<String>::new());
    let r = s.rules_at(e5.activation_slot).unwrap();
    let floors: Vec<u128> = r.fee_resources.iter().map(|(_, f)| f.min_base_fee).collect();
    assert_eq!(floors, [1_600_000_000_000, 16_000_000_000]);
    assert_eq!(r.tdh_agree_mode(), 1);
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(check_cut(&file, None, &e0(), NID), Vec::<String>::new());
}

#[test]
fn a_placeholder_and_what_rule_entry_refuses() {
    // No day: a placeholder with the version's params.
    let p = rule_entry(&sched(&[e0()]), 2, None).unwrap();
    assert!(is_placeholder(&p) && p.params.is_empty() && p.rule_version == 2);
    let p3 = rule_entry(&sched(&[e0(), e2()]), 3, None).unwrap();
    assert!(is_placeholder(&p3) && p3.params.len() == 4);
    let err = |r: Result<Entry, String>| r.unwrap_err();
    // Nothing follows a placeholder.
    assert!(err(rule_entry(&sched(&[e0(), p]), 3, Some(d0() + 3))).contains("placeholder"));
    // The day must start after the last entry's activation.
    assert!(err(rule_entry(&sched(&[e0()]), 2, Some(d0()))).contains("does not start after"));
    assert!(err(rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 1))).contains("does not start after"));
    // The next rule version only.
    assert!(err(rule_entry(&sched(&[e0()]), 3, Some(d0() + 3))).contains("not the next"));
    assert!(err(rule_entry(&sched(&[e0(), e2()]), 2, Some(d0() + 3))).contains("not the next"));
    // A version this release builds no entry for: the switch, after rows 6
    // (P61 1.14), 7 (1.15), 8 (the handle limits), 9 (P61 1.9, 1.29), the
    // pTDH row (P65), rows 11 to 19 and any row after them, which it
    // builds, as it builds rule version 5's.
    let e3 = rule_entry(&sched(&[e0(), e2()]), 3, Some(d0() + 3)).unwrap();
    let e4 = rule_entry(&sched(&[e0(), e2(), e3.clone()]), 4, Some(d0() + 4)).unwrap();
    let e5 = rule_entry(&sched(&[e0(), e2(), e3.clone(), e4.clone()]), 5, Some(d0() + 5)).unwrap();
    let e6 = rule_entry(&sched(&[e0(), e2(), e3.clone(), e4.clone(), e5.clone()]), 6, Some(d0() + 6)).unwrap();
    assert_eq!(e6.params, chain_tx::membership::entry_params([0; 32]));
    let six = sched(&[e0(), e2(), e3.clone(), e4.clone(), e5.clone(), e6.clone()]);
    let e7 = rule_entry(&six, 7, Some(d0() + 7)).unwrap();
    assert_eq!(e7.params, chain_tx::waves::entry_params([0; 32]));
    let seven = sched(&[e0(), e2(), e3.clone(), e4.clone(), e5.clone(), e6.clone(), e7.clone()]);
    let e8 = rule_entry(&seven, 8, Some(d0() + 8)).unwrap();
    assert_eq!(e8.params, chain_tx::handles::entry_params());
    let eight = sched(&[e0(), e2(), e3.clone(), e4.clone(), e5.clone(), e6.clone(), e7.clone(), e8.clone()]);
    let e9 = rule_entry(&eight, 9, Some(d0() + 9)).unwrap();
    assert_eq!(Some(e9.params.clone()), chain_tx::versions::entry_params(9));
    let nine = sched(&[e0(), e2(), e3.clone(), e4.clone(), e5.clone(), e6.clone(), e7.clone(), e8.clone(), e9.clone()]);
    let e10 = rule_entry(&nine, 10, Some(d0() + 10)).unwrap();
    // Row 10's entry: the pTDH row's, the proposals' and the merges' keys, ascending.
    assert_eq!(Some(e10.params.clone()), chain_tx::versions::entry_params(10));
    assert_eq!(e10.params, chain_tx::versions::row10_params());
    let ten = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
    ]);
    let e11 = rule_entry(&ten, 11, Some(d0() + 11)).unwrap();
    assert_eq!(e11.params, chain_tx::versions::row11_params());
    let eleven = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
    ]);
    let e12 = rule_entry(&eleven, 12, Some(d0() + 12)).unwrap();
    assert_eq!(e12.params, chain_tx::versions::row12_params());
    let twelve = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
        e12.clone(),
    ]);
    let e13 = rule_entry(&twelve, 13, Some(d0() + 13)).unwrap();
    assert_eq!(e13.params, chain_tx::versions::row13_params());
    let thirteen = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
        e12.clone(),
        e13.clone(),
    ]);
    let e14 = rule_entry(&thirteen, 14, Some(d0() + 14)).unwrap();
    assert_eq!(e14.params, chain_tx::versions::row14_params());
    let fourteen = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
        e12.clone(),
        e13.clone(),
        e14.clone(),
    ]);
    let e15 = rule_entry(&fourteen, 15, Some(d0() + 15)).unwrap();
    assert_eq!(e15.params, chain_tx::versions::row15_params());
    let fifteen = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
        e12.clone(),
        e13.clone(),
        e14.clone(),
        e15.clone(),
    ]);
    let e16 = rule_entry(&fifteen, 16, Some(d0() + 16)).unwrap();
    // Row 16's entry: none, 3.3's no-change day.
    assert!(e16.params.is_empty());
    let sixteen = sched(&[
        e0(),
        e2(),
        e3.clone(),
        e4.clone(),
        e5.clone(),
        e6.clone(),
        e7.clone(),
        e8.clone(),
        e9.clone(),
        e10.clone(),
        e11.clone(),
        e12.clone(),
        e13.clone(),
        e14.clone(),
        e15.clone(),
        e16.clone(),
    ]);
    let e17 = rule_entry(&sixteen, 17, Some(d0() + 17)).unwrap();
    // Row 17's entry: delayed large payments' three keys and
    // walletCosignFromRuleVersion at 17.
    assert_eq!(e17.params, chain_tx::versions::row17_params());
    let seventeen = sched(&[e0(), e2(), e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17]);
    let e18 = rule_entry(&seventeen, 18, Some(d0() + 18)).unwrap();
    // Row 18's entry: its five keyed families' keys with approvalsContract
    // zero, maxTxWork and ethAttestWindow.
    assert_eq!(e18.params, chain_tx::versions::row18_params());
    let after = sched(&[seventeen.entries().to_vec(), vec![e18]].concat());
    let e19 = rule_entry(&after, 19, Some(d0() + 19)).unwrap();
    assert_eq!(e19.params, Rules::joint_entry());
    let placeholder = rule_entry(&after, 19, None).unwrap();
    assert!(is_placeholder(&placeholder));
    assert_eq!(placeholder.params, e19.params);
    let mut joint = [after.entries().to_vec(), vec![e19]].concat();
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    for v in 20..switch {
        joint.push(rule_entry(&sched(&joint), v, Some(d0() + v)).unwrap());
    }
    let why = err(rule_entry(&sched(&joint), switch, Some(d0() + switch)));
    assert!(why.contains(&format!("no entry for rule version {switch}")), "{why}");
    // No entry 0.
    assert_eq!(err(rule_entry(&sched(&[]), 1, Some(d0()))), NO_ENTRY_0);
}

#[test]
fn the_schedule_a_node_runs() {
    let (e0, e2) = (e0(), e2());
    let ok = node_schedule(&[e0.clone(), e2.clone()], &[], &e0, NID).unwrap();
    assert_eq!(ok.entries(), [e0.clone(), e2.clone()]);
    // A placeholder, by its index in the release, then in `taken`.
    let p = rule_entry(&sched(std::slice::from_ref(&e0)), 2, None).unwrap();
    assert_eq!(node_schedule(&[e0.clone(), p.clone()], &[], &e0, NID).unwrap_err(), vec![placeholder_fault(1)]);
    assert_eq!(node_schedule(std::slice::from_ref(&e0), &[p], &e0, NID).unwrap_err(), vec![placeholder_fault(1)]);
    // Entry 0 must be the genesis entry, byte for byte.
    let other = Entry::new(1, Rules::v1(NID).params(), 0, e0.activation_time_ms + DAY_MS);
    assert_eq!(node_schedule(&[other, e2.clone()], &[], &e0, NID).unwrap_err(), vec![NOT_GENESIS.to_string()]);
    assert_eq!(node_schedule(&[], &[], &e0, NID).unwrap_err(), vec![NO_ENTRY_0.to_string()]);
    // The same entry from the release and the list counts once; a list
    // entry that differs from the release's for one activation is refused,
    // both named, whether they share the slot or only the time.
    let once = node_schedule(&[e0.clone(), e2.clone()], std::slice::from_ref(&e2), &e0, NID).unwrap();
    assert_eq!(once.entries().len(), 2);
    let differs =
        Entry::new(2, vec![(0x0101, 30_000u32.to_be_bytes().to_vec())], e2.activation_slot, e2.activation_time_ms);
    let refused = node_schedule(&[e0.clone(), e2.clone()], &[differs], &e0, NID).unwrap_err();
    let want = format!(
        "the release's entry 1 (slot {s}, time {t} ms) and the list's entry 0 (slot {s}, time {t} ms) share an \
         activation and differ",
        s = e2.activation_slot,
        t = e2.activation_time_ms
    );
    assert_eq!(refused, vec![want]);
    let same_time = Entry::new(2, vec![], e2.activation_slot + 1, e2.activation_time_ms);
    let refused = node_schedule(&[e0.clone(), e2.clone()], &[same_time], &e0, NID).unwrap_err();
    assert!(refused.len() == 1 && refused[0].contains(&format!("slot {}", e2.activation_slot + 1)), "{refused:?}");
    // The release's own entries all count, a repeat included, so a release
    // that repeats an entry is refused, as the reference's sorted schedule
    // is (its activation times don't strictly increase).
    let repeat = node_schedule(&[e0.clone(), e2.clone(), e2.clone()], &[], &e0, NID).unwrap_err();
    assert!(repeat.iter().any(|f| f.starts_with("entry 2:")), "{repeat:?}");
    // What `check` refuses is refused: an entry off the day's start.
    let off = Entry::new(2, vec![], spd() + 1, u64::from(d0() + 1) * DAY_MS + 30_000);
    let faults = node_schedule(&[e0.clone(), off], &[], &e0, NID).unwrap_err();
    assert!(faults.iter().any(|f| f.starts_with("entry 1:")), "{faults:?}");
}

#[test]
fn the_cut_refuses_a_placeholder_and_a_rewrite() {
    let (e0, e2) = (e0(), e2());
    let file = |es: &[Entry]| encode_schedule_file(es).unwrap();
    // A first file, its prefix entry 0 alone, and a later one carrying it.
    assert_eq!(check_cut(&file(&[e0.clone(), e2.clone()]), None, &e0, NID), Vec::<String>::new());
    assert_eq!(check_cut(&file(std::slice::from_ref(&e0)), None, &e0, NID), Vec::<String>::new());
    let prev = file(&[e0.clone(), e2.clone()]);
    let e3 = rule_entry(&sched(&[e0.clone(), e2.clone()]), 3, None).unwrap();
    // A placeholder: refused by its index.
    assert_eq!(check_cut(&file(&[e0.clone(), e2.clone(), e3]), Some(&prev), &e0, NID), vec![placeholder_fault(2)]);
    let p2 = rule_entry(&sched(std::slice::from_ref(&e0)), 2, None).unwrap();
    assert_eq!(check_cut(&file(&[e0.clone(), p2]), None, &e0, NID), vec![placeholder_fault(1)]);
    // A release that rewrites or drops an entry the previous one carried.
    let moved = rule_entry(&sched(std::slice::from_ref(&e0)), 2, Some(d0() + 2)).unwrap();
    let rewrite = check_cut(&file(&[e0.clone(), moved]), Some(&prev), &e0, NID);
    assert!(rewrite.iter().any(|f| f.starts_with("entry 1: the previous release carried")), "{rewrite:?}");
    let dropped = check_cut(&file(std::slice::from_ref(&e0)), Some(&prev), &e0, NID);
    assert!(dropped.iter().any(|f| f.starts_with("entry 1: the previous release carried")), "{dropped:?}");
    // An entry 0 that is not the genesis entry, valid on its own (a day
    // later, its issuanceStartDay its day): that one reason, once.
    let r = Rules { issuance_start_day: d0() + 1, ..Rules::v1(NID) };
    let other = Entry::new(1, r.params(), 0, u64::from(d0() + 1) * DAY_MS);
    assert_eq!(check_cut(&file(&[other]), None, &e0, NID), vec![NOT_GENESIS.to_string()]);
    // Bytes that are no ScheduleFile, this one's or the previous one's,
    // said in words.
    let list_header = [0x41, 0x12, 0, 1, 0, 0, 0, 0];
    assert_eq!(
        check_cut(&list_header, None, &e0, NID),
        vec!["the schedule file does not decode: another schema ID or version".to_string()]
    );
    assert_eq!(
        check_cut(&[0x41, 0x11, 0], None, &e0, NID),
        vec!["the schedule file does not decode: the bytes end inside a field".to_string()]
    );
    assert!(check_cut(&prev, Some(&[1, 2, 3]), &e0, NID)[0].starts_with("the previous release's schedule file"));
}

#[test]
fn the_cut_takes_the_file_in_activation_order() {
    let (e0, e2) = (e0(), e2());
    let file = |es: &[Entry]| encode_schedule_file(es).unwrap();
    // A repeated entry: equal times don't strictly increase.
    let repeat = check_cut(&file(&[e0.clone(), e2.clone(), e2.clone()]), None, &e0, NID);
    assert!(!repeat.is_empty() && repeat.iter().all(|f| f.starts_with("entry 2:")), "{repeat:?}");
    // Two value entries out of activation order pass, as every node and
    // the reference sort them.
    let earlier = Entry::new(1, vec![], spd(), u64::from(d0() + 1) * DAY_MS);
    let later = Entry::new(1, vec![], 2 * spd(), u64::from(d0() + 2) * DAY_MS);
    assert!(node_schedule(&[e0.clone(), later.clone(), earlier.clone()], &[], &e0, NID).is_ok());
    assert_eq!(check_cut(&file(&[e0.clone(), later, earlier]), None, &e0, NID), Vec::<String>::new());
    // 3.3's publisher rule: release 1 ships [e0, rule version 2 at day
    // 10]; the list then announces a value entry at day 6, under rule
    // version 1, which every node takes; release 2 must carry it after the
    // entries release 1 shipped, out of activation order. It ships.
    let rv2 = rule_entry(&sched(std::slice::from_ref(&e0)), 2, Some(d0() + 10)).unwrap();
    let v6 = Entry::new(1, vec![], 6 * spd(), u64::from(d0() + 6) * DAY_MS);
    let r1 = file(&[e0.clone(), rv2.clone()]);
    assert_eq!(check_cut(&r1, None, &e0, NID), Vec::<String>::new());
    let r2 = file(&[e0.clone(), rv2.clone(), v6.clone()]);
    assert_eq!(check_cut(&r2, Some(&r1), &e0, NID), Vec::<String>::new());
    assert!(node_schedule(&[e0.clone(), rv2.clone(), v6], &[], &e0, NID).is_ok());
    // `check`'s faults name the file's index: an entry at day 6 off its
    // day's start, third in the file and second in activation order.
    let off6 = Entry::new(1, vec![], 6 * spd() + 1, u64::from(d0() + 6) * DAY_MS + 30_000);
    let named = check_cut(&file(&[e0.clone(), rv2, off6]), None, &e0, NID);
    assert!(!named.is_empty() && named.iter().all(|f| f.starts_with("entry 2:")), "{named:?}");
    // A placeholder doesn't hide the failures before it: an entry off the
    // day's start beside it is still named.
    let off = Entry::new(2, vec![], spd() + 1, u64::from(d0() + 1) * DAY_MS + 30_000);
    let p = Entry::new(3, vec![], u64::MAX, u64::MAX);
    let both = check_cut(&file(&[e0.clone(), off, p]), None, &e0, NID);
    assert!(both.contains(&placeholder_fault(2)), "{both:?}");
    assert!(both.iter().any(|f| f.starts_with("entry 1:")), "{both:?}");
    // An entry dated after a placeholder is named once, by its own index;
    // `check` reads only the entries before the first placeholder, so an
    // entry after it that is off its day's start adds nothing more.
    let p2 = rule_entry(&sched(std::slice::from_ref(&e0)), 2, None).unwrap();
    let off_after = Entry::new(2, vec![], spd() + 1, u64::from(d0() + 1) * DAY_MS + 30_000);
    let after = check_cut(&file(&[e0.clone(), p2, off_after]), None, &e0, NID);
    assert_eq!(after, vec![placeholder_fault(1), "entry 2: dated after a placeholder".to_string()]);
    // An entry dated at or before genesis sorts first, so `check` reads it
    // as the schedule's entry 0 and genesis as entry 1; the cut names it
    // by its file index, in take_list's words.
    for (i, t) in [(1, u64::from(d0() - 1) * DAY_MS), (2, u64::from(d0()) * DAY_MS)] {
        let early = Entry::new(1, vec![], 0, t);
        let mut es = vec![e0.clone(), e2.clone()];
        es.insert(i, early);
        let got = check_cut(&file(&es), None, &e0, NID);
        assert!(got.contains(&format!("entry {i}: activates at or before genesis")), "{got:?}");
        assert!(
            !got.iter().any(|f| f.contains("at or before genesis") && !f.starts_with(&format!("entry {i}:"))),
            "{got:?}"
        );
    }
}

#[test]
fn the_entries_still_to_come() {
    let s = sched(&[e0(), e2()]);
    assert_eq!(s.pending(0), [e2()]);
    assert_eq!(s.pending(spd() - 1), [e2()]);
    assert!(s.pending(spd()).is_empty());
}
