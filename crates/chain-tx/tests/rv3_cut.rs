//! Rule version 3's entry at rc.18's cut, ready for either answer at the
//! cut. Whether rc.18 carries the entry, and on what day A, is the owner's
//! call; this file makes A the only open value.
//!
//! rc.18's ScheduleFile would be rc.17's, entry 0 alone (the genesis's),
//! then rule version 2's entry on day D2 and rule version 3's on day A > D2,
//! each built by `rule_entry`. Rule version 3's ScheduleEntry,
//! `(uint32 ruleVersion, set<RuleParam> params, uint64 activationSlot,
//! uint64 activationTimeMs, bytes32 programIdsRoot)`, is RULE_V3_ENTRY's
//! params (proposerWindowEpochs 4, vestDivisor 90, offRosterWorkBps 2,000,
//! vestRule 2) with A's slot and time; nothing else in it varies with A or
//! D2.
//!
//! Entry 0 is the chain's: rc.17's ScheduleFile (`RC17_SCHEDULE`), whose
//! keccak256 the genesis commits. It activates on 13 November 2026 at
//! 12:00 UTC, 1,794,571,200,000 ms, at slot 0, with 30 s slots and
//! issuanceStartDay 20,770, on NETWORK_ID_CHAIN_1. Rule version 2's entry
//! sets no value, so A's slot is 2,880 x (A - 20,770) - 1,440 whatever D2
//! is: (A x 86,400,000 - 1,794,571,200,000) / 30,000.
//!
//! At the cut, give the two dates and run this file;
//! `the_entry_for_the_dates_given` prints both entries' bytes, rc.18's
//! ScheduleFile and check_cut's verdict:
//!
//! ```text
//! RV2_DATE=YYYY-MM-DD RV3_DATE=YYYY-MM-DD cargo test -p chain-tx --test rv3_cut -- --nocapture the_entry_for_the_dates_given
//! ```
//!
//! P61 3.3 as rc.18 had it (the reference, lines 3852-3863) gives the
//! earliest day for either: the first UTC day start at least 12 hours after
//! the release list that first names the release is published
//! (`earliest_day`; the list's `published` is in seconds). That is rc.18's
//! rule, kept as it ran; from rc.25 the notice is 6 hours
//! (chain_node::release_schedule::NOTICE_MS).
//!
//! Since rc17-core draft A (M3 and M4b) neither of this release's two
//! guards stands, so rc.18's file passes the cut and 3.2/3.4's check
//! clean. A hand-made entry 2 with one fault of `Rules::faults` shows the
//! cut still reads entry 2, so a clean pass is not a vacuous one.

use chain_tx::hash::{keccak256, unhex32};
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::params::key_name_type;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{
    check_cut, decode_schedule_file, encode_schedule_file, rule_entry, Entry, Schedule, RULE_V3_ENTRY,
};

const NID: [u8; 32] = NETWORK_ID_CHAIN_1;

/// rc.17's ScheduleFile, entry 0 alone: the node lane's
/// `crates/chain-node/release/schedule.prev.bin` (the reference,
/// draft B and draft C, the pinned fixture),
/// byte for byte. Its params are rule values alone: no address, no name.
const RC17_SCHEDULE: &[u8] = include_bytes!("../vectors/release/rc17-schedule.bin");

/// The keccak256 of the genesis's `schedule` file, entry 0 alone, as the
/// chain's `genesis.hashes` commits it (its `schedule` line; the node
/// lane's `crates/chain-node/genesis/genesis.hashes`, beside its
/// `networkId` line, NETWORK_ID_CHAIN_1).
const GENESIS_SCHEDULE_KECCAK: &str = "0xe459a7b60ffec4304e0d1be3c72b235af88716dc097792e50065e1316308e861";

/// The sample days: rule version 2's on 16 November 2026, rule version 3's
/// on the 17th.
const SAMPLE_D2: u32 = 20_773;
const SAMPLE_A: u32 = 20_774;

/// Rule version 3's ScheduleEntry at SAMPLE_A, by hand from 3.3's layout:
/// ruleVersion 3; 4 params, each (uint16 key, uint32 length 2, uint16
/// value): 0x040C 4, 0x0904 90, 0x090B 2,000, 0x090C 2; activationSlot
/// 10,080 (2,880 x 4 - 1,440); activationTimeMs 1,794,873,600,000 (20,774 x
/// 86,400,000); programIdsRoot zero.
const SAMPLE_ENTRY_HEX: &str = "00000003\
    00000004\
    040c000000020004\
    090400000002005a\
    090b0000000207d0\
    090c000000020002\
    0000000000002760\
    000001a1e6cda800\
    0000000000000000000000000000000000000000000000000000000000000000";

/// The chain's entry 0, from rc.17's file.
fn e0() -> Entry {
    decode_schedule_file(RC17_SCHEDULE).unwrap().remove(0)
}

/// rc.18's entries: entry 0, rule version 2's on day `d2`, rule version
/// 3's on day `a`.
fn rc18(d2: u32, a: u32) -> Result<Vec<Entry>, String> {
    let e2 = rule_entry(&Schedule::new(vec![e0()], NID), 2, Some(d2))?;
    let e3 = rule_entry(&Schedule::new(vec![e0(), e2.clone()], NID), 3, Some(a))?;
    Ok(vec![e0(), e2, e3])
}

/// One ScheduleEntry's bytes: a one-entry ScheduleFile less its header
/// (uint16 schema, uint16 version, uint32 count).
fn entry_bytes(e: &Entry) -> Vec<u8> {
    encode_schedule_file(std::slice::from_ref(e)).unwrap()[8..].to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The UTC day number of a date, YYYY-MM-DD, as schedule-cut's `--set`
/// takes it (days since 1970-01-01; the civil calendar's days-from-civil).
fn day_of_date(d: &str) -> Option<u32> {
    let p: Vec<&str> = d.split('-').collect();
    if p.len() != 3 || p[0].len() != 4 || p[1].len() != 2 || p[2].len() != 2 {
        return None;
    }
    // ASCII digits alone, as schedule-cut takes them: Rust's integer parse
    // would take a sign ("2026-+1-17").
    if !p.iter().all(|f| f.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let (y, m, dd): (i64, i64, i64) = (p[0].parse().ok()?, p[1].parse().ok()?, p[2].parse().ok()?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let len = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) || dd < 1 || dd > len[(m - 1) as usize] {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + dd - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u32::try_from(era * 146_097 + doe - 719_468).ok()
}

/// The earliest day for an entry that raises the rule version under
/// $fake6529 (P61 3.3): the first UTC day start at least 12 hours after
/// the release list that first names its release is published. `published`
/// is the list's field, Unix seconds (publishedMs = published x 1,000).
fn earliest_day(published: u64) -> u32 {
    u32::try_from((published * 1_000 + 43_200_000).div_ceil(DAY_MS)).unwrap()
}

/// rc.18's file at D2 and A, which the cut and 3.2/3.4's check pass
/// clean, the previous release's file being rc.17's.
fn cut(d2: u32, a: u32) -> (Vec<Entry>, Vec<u8>) {
    let es = rc18(d2, a).unwrap_or_else(|e| panic!("rule_entry at D2 {d2}, A {a}: {e}"));
    assert_eq!(Schedule::new(es.clone(), NID).check(), Vec::<String>::new(), "3.2 and 3.4's check");
    let file = encode_schedule_file(&es).unwrap();
    assert_eq!(check_cut(&file, Some(RC17_SCHEDULE), &e0(), NID), Vec::<String>::new(), "check_cut");
    (es, file)
}

#[test]
fn entry_0_is_the_genesiss() {
    assert_eq!(RC17_SCHEDULE.len(), 1_063);
    assert_eq!(keccak256(RC17_SCHEDULE), unhex32(GENESIS_SCHEDULE_KECCAK).unwrap());
    let es = decode_schedule_file(RC17_SCHEDULE).unwrap();
    assert_eq!(es.len(), 1);
    let e0 = &es[0];
    assert_eq!((e0.rule_version, e0.activation_slot, e0.activation_time_ms), (1, 0, 1_794_571_200_000));
    assert_eq!(e0.activation_time_ms, 20_770 * DAY_MS + 12 * 3_600_000, "13 November 2026, 12:00 UTC");
    let r = Schedule::new(es.clone(), NID).rules(0).cloned().unwrap();
    assert_eq!((r.slot_ms, r.issuance_start_day, r.version), (30_000, 20_770, 1));
    assert_eq!(chain_tx::hash::hex(&NID), "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
    // rc.17's file passes the cut on its own, as its entry 0 is the genesis's.
    assert_eq!(check_cut(RC17_SCHEDULE, None, e0, NID), Vec::<String>::new());
}

#[test]
fn rule_version_3s_params_are_rule_v3_entrys() {
    let names: Vec<(String, u16)> =
        RULE_V3_ENTRY.iter().map(|(k, v)| (key_name_type(*k).unwrap().0.to_string(), *v)).collect();
    let want = [("proposerWindowEpochs", 4), ("vestDivisor", 90), ("offRosterWorkBps", 2_000), ("vestRule", 2)];
    assert_eq!(names, want.map(|(n, v)| (n.to_string(), v)));
    let e3 = &rc18(SAMPLE_D2, SAMPLE_A).unwrap()[2];
    let params: Vec<(u16, Vec<u8>)> = RULE_V3_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect();
    assert_eq!((e3.rule_version, &e3.params), (3, &params));
}

#[test]
fn the_entry_at_the_sample_day() {
    let e3 = &rc18(SAMPLE_D2, SAMPLE_A).unwrap()[2];
    let golden: String = SAMPLE_ENTRY_HEX.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(hex(&entry_bytes(e3)), golden);
    assert_eq!((e3.activation_slot, e3.activation_time_ms), (10_080, 1_794_873_600_000));
    // Only the slot and the time move with A, and D2 moves neither: the
    // first 40 bytes (the version and the params) and the last 32
    // (programIdsRoot) are the same at any A; bytes 40 to 55 are the slot
    // and the time.
    let at = |d2, a| entry_bytes(&rc18(d2, a).unwrap()[2]);
    let (sample, later, other_d2) = (at(SAMPLE_D2, SAMPLE_A), at(SAMPLE_D2, SAMPLE_A + 9), at(20_771, SAMPLE_A));
    assert_eq!(sample.len(), 88);
    assert_eq!((&sample[..40], &sample[56..]), (&later[..40], &later[56..]));
    assert_ne!(sample[40..56], later[40..56]);
    assert_eq!(sample, other_d2);
    let slot_time = |b: &[u8]| {
        (u64::from_be_bytes(b[40..48].try_into().unwrap()), u64::from_be_bytes(b[48..56].try_into().unwrap()))
    };
    let a = SAMPLE_A + 9;
    assert_eq!(slot_time(&later), (u64::from(a - 20_770) * 2_880 - 1_440, u64::from(a) * DAY_MS));
    assert_eq!(slot_time(&later).0, (u64::from(a) * DAY_MS - 1_794_571_200_000) / 30_000);
}

#[test]
fn rc18s_file_passes_the_cut() {
    let (es, file) = cut(SAMPLE_D2, SAMPLE_A);
    assert_eq!(es.len(), 3);
    // rc.17's file is the prefix, byte for byte.
    assert_eq!(&file[8..RC17_SCHEDULE.len()], &RC17_SCHEDULE[8..]);
    assert_eq!(file.len(), RC17_SCHEDULE.len() + entry_bytes(&es[1]).len() + 88);
    // The rule set in force from A is rule version 3's, the entry's values,
    // and no rule of Rules::faults refuses it: no guard stands.
    let r = Schedule::new(es.clone(), NID).rules_at(es[2].activation_slot).cloned().unwrap();
    assert_eq!(
        (r.version, r.proposer_window_epochs, r.vest_rule, r.vest_divisor, r.off_roster_work_bps),
        (3, 4, 2, 90, 2_000)
    );
    assert_eq!(r.faults(), Vec::<String>::new());
    // Without rule version 3's entry, rc.18's file passes outright.
    let without = encode_schedule_file(&es[..2]).unwrap();
    assert_eq!(check_cut(&without, Some(RC17_SCHEDULE), &e0(), NID), Vec::<String>::new());
}

#[test]
fn the_cut_reads_entry_2() {
    // The positive control: rule version 3's entry with proposerBoostPct
    // 101 beside its four params, one fault of Rules::faults. The cut and
    // the check name it on entry 2, and nothing else.
    let es = rc18(SAMPLE_D2, SAMPLE_A).unwrap();
    let mut params = es[2].params.clone();
    params.push((0x0502, 101u16.to_be_bytes().to_vec()));
    params.sort_by_key(|(k, _)| *k);
    assert_eq!(key_name_type(0x0502).unwrap().0, "proposerBoostPct");
    let bad = Entry::new(3, params, es[2].activation_slot, es[2].activation_time_ms);
    let all = vec![es[0].clone(), es[1].clone(), bad];
    let want = vec!["entry 2: proposerBoostPct at most 100".to_string()];
    assert_eq!(Schedule::new(all.clone(), NID).check(), want);
    let file = encode_schedule_file(&all).unwrap();
    assert_eq!(check_cut(&file, Some(RC17_SCHEDULE), &e0(), NID), want);
}

#[test]
fn a_comes_after_d2() {
    let refused = |d2, a| rc18(d2, a).unwrap_err();
    assert!(refused(SAMPLE_D2, SAMPLE_D2).contains("does not start after"));
    assert!(refused(SAMPLE_D2, SAMPLE_D2 - 1).contains("does not start after"));
    // Rule version 3's entry needs rule version 2's before it.
    let e = rule_entry(&Schedule::new(vec![e0()], NID), 3, Some(SAMPLE_A)).unwrap_err();
    assert!(e.contains("not the next"), "{e}");
    // D2 itself comes after entry 0: day 20,770 starts before 12:00 that day.
    assert!(rule_entry(&Schedule::new(vec![e0()], NID), 2, Some(20_770)).unwrap_err().contains("does not start after"));
    // The day after D2 is the earliest A.
    cut(SAMPLE_D2, SAMPLE_D2 + 1);
    cut(20_771, 20_772);
}

#[test]
fn the_earliest_day_after_a_list() {
    // The list's `published`, Unix seconds, at hour `h` of day N.
    let n = 20_773u64;
    let at = |h: u64, s: u64| n * 86_400 + h * 3_600 + s;
    // Published at 10:00 UTC on day N: 12 hours on is 22:00, so day N + 1.
    assert_eq!(earliest_day(at(10, 0)), 20_774);
    // At 13:00: 01:00 on N + 1 is past its start, so day N + 2.
    assert_eq!(earliest_day(at(13, 0)), 20_775);
    // At 12:00 exactly: N + 1's start is 12 hours on, so it counts.
    assert_eq!(earliest_day(at(12, 0)), 20_774);
    assert_eq!(earliest_day(at(12, 1)), 20_775);
    assert_eq!(earliest_day(at(0, 0)), 20_774);
}

#[test]
fn dates_and_days() {
    assert_eq!(day_of_date("1970-01-01"), Some(0));
    assert_eq!(day_of_date("2026-11-12"), Some(20_769));
    assert_eq!(day_of_date("2026-11-13"), Some(20_770));
    assert_eq!(day_of_date("2026-11-17"), Some(SAMPLE_A));
    assert_eq!(day_of_date("2028-02-29"), Some(21_243));
    for bad in [
        "2026-11-31",
        "2027-02-29",
        "2026-13-01",
        "2026-1-17",
        "17-11-2026",
        "2026-11-17x",
        "",
        "2026-+1-17",
        "+026-11-17",
        "2026-11-+7",
        "2026-11- 7",
    ] {
        assert_eq!(day_of_date(bad), None, "{bad}");
    }
}

#[test]
fn the_entry_for_the_dates_given() {
    // RV2_DATE and RV3_DATE, YYYY-MM-DD, both or neither; neither runs the
    // sample days.
    let date = |var: &str| std::env::var(var).ok().map(|v| v.trim().to_string());
    let (d2, a) = match (date("RV2_DATE"), date("RV3_DATE")) {
        (None, None) => (SAMPLE_D2, SAMPLE_A),
        (Some(d2), Some(a)) => (
            day_of_date(&d2).unwrap_or_else(|| panic!("RV2_DATE {d2:?} isn't YYYY-MM-DD")),
            day_of_date(&a).unwrap_or_else(|| panic!("RV3_DATE {a:?} isn't YYYY-MM-DD")),
        ),
        _ => panic!("give RV2_DATE and RV3_DATE both, or neither for the sample days"),
    };
    let (es, file) = cut(d2, a);
    println!("rule version 2's entry, day {d2}: {}", hex(&entry_bytes(&es[1])));
    println!("rule version 3's entry, day {a}: {}", hex(&entry_bytes(&es[2])));
    println!("rc.18's ScheduleFile: {}", hex(&file));
    println!("check_cut, the previous file rc.17's, and 3.2/3.4's check: both pass");
}
