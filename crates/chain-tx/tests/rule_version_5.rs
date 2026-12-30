//! Rule version 5 (8.10; the one-chain design 2.3) leaves rule versions 1
//! to 4 as they were: rc.24's ScheduleFile, the one the first chain runs,
//! decodes to the same rule sets, each with the same params byte for byte
//! (their paramsHash pinned at rc.24's code, draft A), and they read the
//! equality rule and no attestation. Rule version 1's and rule set L's
//! params are pinned the same way. And rule version 5's entry after rc.24's
//! file, as `schedule-cut --set rv5=<day>` builds it (`rule_entry`), makes a
//! schedule the node runs and the cut takes, rule versions 1 to 4 as they
//! were.

use chain_tx::hash::{hex, keccak256, unhex, unhex32};
use chain_tx::params::{encode_params, params_hash, KEYS_V5};
use chain_tx::rules::{Rules, DAY_MS, FIRST_CHAIN_SWITCH_RULE_VERSION, TDH_AGREE_RULE_VERSION};
use chain_tx::schedule::{
    check_cut, decode_schedule_file, encode_schedule_file, node_schedule, placeholder_fault, rule_entry,
    rule_v5_params, schedule_root, Entry, Schedule,
};

/// rc.24's `crates/chain-node/release/schedule.bin` (and rc.25's
/// `schedule.prev.bin`): entry 0, the genesis's, then rule versions 2, 3
/// and 4 on 2026-11-17, -18 and -20.
const RC24_SCHEDULE: &str = concat!(
    "41110001000000040000000100000051010100000004000075300102000000020008010300000004000001f401040000",
    "0004000042680201000000040000400002020000000400004000020300000004000001d2020400000004000010000205",
    "000000040000080002110000000e000100000080000000000000000002120000000e0010000008000000000000000000",
    "02130000000e001000001800000000000000000002140000000e000800001800000000000000000002150000000e0004",
    "00001000000000000000000002160000000e040000003d900000000001312d0002170000000e00000000000000000000",
    "0000000002180000000e000000000000000000000000000002190000000e0000000000000000000000000000021a0000",
    "000e0000000000000000000000000000021b0000000e0000000000000000000000000000021c0000000e000000000000",
    "000000000000000003010000000400004e20030200000002002003030000000200180304000000020004030500000002",
    "00080306000000020003030700000002000803080000000200030309000000020001030a0000000400004e20030b0000",
    "00020040030c000000040000400004010000000200c80402000000020010040300000008000000000000000004040000",
    "00020002040500000002001004060000000235e404070000000404b87f00040800000002000504090000000a001e016d",
    "05b502da0007040a0000000100040b000000010005010000000200010502000000020028050300000002000205040000",
    "00020003050500000002000105060000000200020507000000080000000005265c0005080000000800000000240c8400",
    "05090000000207cf050a000000020006050b000000022710060100000004000000010602000000080000000005265c00",
    "06030000000800000000005b8d800604000000020010060f000000020020061000000002040007010000000400000000",
    "0702000000040000003207110000002501000600000000000020000000000000003d90000000000000000000009184e7",
    "2a0000000807120000002502000600000000009896800000000001312d00000000000000000000000174876e80000008",
    "08010000000203e808020000000400000400090100000002000109020000000400005122090300000002138809040000",
    "0002005b09050000001000000000000000000de0b6b3a764000009060000000100090700000010000000000000000000",
    "0886c98b76000009080000000400004000090900000020805b35235135136ad5839eac3681ad25542413fad4eb1b6d19",
    "e9f491d047872e090a000000020007090b0000000205460a0100000004006ddd000a020000000800000000240c84000a",
    "0300000002001e0000000000000000000001a1d4c7660000000000000000000000000000000000000000000000000000",
    "0000000000000000000002000000000000000000002760000001a1e6cda8000000000000000000000000000000000000",
    "0000000000000000000000000000000000000300000004040c000000020004090400000002005a090b0000000207d009",
    "0c00000002000200000000000032a0000001a1ebf4040000000000000000000000000000000000000000000000000000",
    "00000000000000000000040000000101050000000400003a980000000000004920000001a1f640bc0000000000000000",
    "00000000000000000000000000000000000000000000000000",
);

/// 6529-chain-1's NETWORK_ID (crates/chain-node/release/schedule.json).
const NETWORK_ID: &str = "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf";

/// What rc.24's code gave for its file: the schedule root, and each entry's
/// rule version, slot, time, registered key count and the paramsHash of
/// its rule set's whole params (`Rules::params`), entry 0's 81 keys to rule
/// version 4's 84.
const RC24_ROOT: &str = "0x7ad9d63e9672aa5325d4aa35b3f4f1ea29cae80a908cca60ea27d8a19782e6bb";
const RC24_RULE_SETS: [(u32, u64, u64, usize, &str); 4] = [
    (1, 0, 1_794_571_200_000, 81, "0xbc564abe36c27892ecc35a82fe8573bdad3eccc58162308b333d96c3a3dfe039"),
    (2, 10_080, 1_794_873_600_000, 81, "0xbc564abe36c27892ecc35a82fe8573bdad3eccc58162308b333d96c3a3dfe039"),
    (3, 12_960, 1_794_960_000_000, 83, "0x3b2a05100b46d52675c61bcaf0de1f44f98d36bebb6937447cd2237fb51c177b"),
    (4, 18_720, 1_795_132_800_000, 84, "0xdcfafb5c34f8899b9beb371e878c17434a254512ae4703e419598934a3a4684a"),
];

/// keccak256 of RuleParams v1 for `Rules::v1(5^32)` (81 keys) and
/// `Rules::with_later_ops(5^32)` (rule set L, 103), at rc.24's code.
const V1_PARAMS: &str = "0xaf53778e4d10f9ff27b9dc8171b685b1b52a010b56dadd12831737c1a5fdda60";
const L_PARAMS: &str = "0xe378a6be639d47e417c1ffc929c9f92043bbe580717aacdd8d4bafdc1ea29bd6";

/// 2026-11-24, the day rule version 5 activates (IMPLEMENTATION.md).
const RV5_DAY: u32 = 20_781;

fn rc24() -> (Vec<u8>, Vec<Entry>, [u8; 32]) {
    let bytes = unhex(RC24_SCHEDULE).unwrap();
    let entries = decode_schedule_file(&bytes).unwrap();
    (bytes, entries, unhex32(NETWORK_ID).unwrap())
}

/// The rule set of each of `s`'s entries against rc.24's: the same version,
/// slot, time, registry size and params, and rule versions 1 to 4's
/// reading of rule version 5's keys.
fn same_as_rc24(s: &Schedule) {
    for (i, &(version, slot, ms, keys, hash)) in RC24_RULE_SETS.iter().enumerate() {
        let (e, r) = (&s.entries()[i], s.rules(i).unwrap());
        assert_eq!((e.rule_version, e.activation_slot, e.activation_time_ms), (version, slot, ms), "entry {i}");
        assert_eq!((r.version, r.registered().len()), (version, keys), "entry {i}");
        assert_eq!(hex(&params_hash(&r.params())), hash, "entry {i}: its params moved");
        assert!(r.params().iter().all(|(k, _)| !KEYS_V5.contains(k)), "entry {i}");
        assert_eq!((r.tdh_agree_mode(), r.tdh_pending_days(), r.tdh_attest_items_max()), (0, 0, 0), "entry {i}");
        assert_eq!(r.tdh_attest_keys_max(), 0, "entry {i}");
        assert_eq!(r.tdh_apply_from_ms, 7_200_000, "entry {i}");
        assert!(r.values_valid(), "entry {i}");
    }
}

#[test]
fn rc24s_schedule_reads_as_it_did() {
    let (bytes, entries, nid) = rc24();
    assert_eq!(entries.len(), 4);
    assert_eq!(encode_schedule_file(&entries).unwrap(), bytes);
    assert_eq!(hex(&schedule_root(&entries)), RC24_ROOT);
    let s = Schedule::new(entries.clone(), nid);
    assert_eq!(s.check(), Vec::<String>::new());
    same_as_rc24(&s);
    assert_eq!(node_schedule(&entries, &[], &entries[0], nid).map(|n| n.entries().len()), Ok(4));
    assert_eq!(check_cut(&bytes, Some(&bytes), &entries[0], nid), Vec::<String>::new());
    // Rule version 1's and rule set L's own params.
    let v1 = Rules::v1([5; 32]);
    let l = Rules::with_later_ops([5; 32]);
    assert_eq!((v1.params().len(), l.params().len()), (81, 103));
    assert_eq!(hex(&keccak256(&encode_params(&v1.params()))), V1_PARAMS);
    assert_eq!(hex(&keccak256(&encode_params(&l.params()))), L_PARAMS);
    assert_eq!((v1.tdh_agree_mode(), l.tdh_agree_mode()), (0, 0));
}

#[test]
fn rule_version_5_after_rc24s_schedule() {
    let (bytes, entries, nid) = rc24();
    assert_eq!(TDH_AGREE_RULE_VERSION, 5);
    let before = Schedule::new(entries.clone(), nid);
    let e5 = rule_entry(&before, TDH_AGREE_RULE_VERSION, Some(RV5_DAY)).unwrap();
    assert_eq!(e5.params, rule_v5_params());
    // 2026-11-20 to -24 is four days of 2,880 slots after rule version 4's
    // slot.
    assert_eq!((e5.activation_slot, e5.activation_time_ms), (18_720 + 4 * 2_880, u64::from(RV5_DAY) * DAY_MS));
    let with = [entries.clone(), vec![e5.clone()]].concat();
    let s = Schedule::new(with.clone(), nid);
    assert_eq!(s.check(), Vec::<String>::new());
    same_as_rc24(&s);
    let r5 = s.rules(4).unwrap();
    assert_eq!((r5.version, r5.registered().len(), r5.tdh_agree_mode(), r5.tdh_apply_from_ms), (5, 90, 1, 0));
    assert_eq!(
        (r5.tdh_pending_days(), r5.tdh_attest_items_max(), r5.tdh_attest_keys_max(), r5.tdh_floor()),
        (7, 2, 4_096, (3, 4))
    );
    // Rule version 4's values carried over: the backup maker, the clock,
    // the currency.
    let r4 = s.rules(3).unwrap();
    assert_eq!(
        Rules {
            version: 4,
            tdh_agree_mode: 0,
            tdh_apply_from_ms: 7_200_000,
            fee_resources: r4.fee_resources.clone(),
            ..r5.clone()
        },
        *r4
    );
    // The slot before rule version 5 runs rule version 4.
    assert_eq!(s.rules_at(e5.activation_slot - 1).unwrap().version, 4);
    assert_eq!(s.rules_at(e5.activation_slot).unwrap().version, 5);
    // The node runs it, and the cut takes the file with rc.24's as its
    // prefix.
    assert_eq!(node_schedule(&with, &[], &entries[0], nid).map(|n| n.entries().len()), Ok(5));
    let file = encode_schedule_file(&with).unwrap();
    assert_eq!(check_cut(&file, Some(&bytes), &entries[0], nid), Vec::<String>::new());
    // Until the owner gives the day it is a placeholder, which the cut
    // refuses by its index and the node never runs.
    let p5 = rule_entry(&before, 5, None).unwrap();
    let held = encode_schedule_file(&[entries.clone(), vec![p5.clone()]].concat()).unwrap();
    assert!(check_cut(&held, Some(&bytes), &entries[0], nid).contains(&placeholder_fault(4)));
    assert!(node_schedule(&[entries.clone(), vec![p5]].concat(), &[], &entries[0], nid).is_err());
    // The switch isn't rule version 5 any more: rows 6 (1.14), 7 (1.15),
    // 8 (the handle limits), 9 (1.9, 1.29), the pTDH row (P65) and rule
    // versions 11's to 18's rows follow rule version 5's entry, and the
    // switch after the dormant row, at 20, which no release builds yet.
    assert_eq!(FIRST_CHAIN_SWITCH_RULE_VERSION, 21);
    let e6 = rule_entry(&s, 6, Some(RV5_DAY + 1)).unwrap();
    let s6 = Schedule::new([with.clone(), vec![e6]].concat(), nid);
    let e7 = rule_entry(&s6, 7, Some(RV5_DAY + 2)).unwrap();
    let s7 = Schedule::new([with.clone(), vec![rule_entry(&s, 6, Some(RV5_DAY + 1)).unwrap(), e7]].concat(), nid);
    let e8 = rule_entry(&s7, 8, Some(RV5_DAY + 3)).unwrap();
    assert_eq!(e8.params, chain_tx::handles::entry_params());
    let s8 = Schedule::new([s7.entries().to_vec(), vec![e8]].concat(), nid);
    let e9 = rule_entry(&s8, 9, Some(RV5_DAY + 4)).unwrap();
    assert_eq!(Some(e9.params.clone()), chain_tx::versions::entry_params(9));
    let s9 = Schedule::new([s8.entries().to_vec(), vec![e9]].concat(), nid);
    let e10 = rule_entry(&s9, 10, Some(RV5_DAY + 5)).unwrap();
    // Row 10's entry: the pTDH row's, the proposals' and the merges' keys, ascending.
    assert_eq!(Some(e10.params.clone()), chain_tx::versions::entry_params(10));
    assert_eq!(e10.params, chain_tx::versions::row10_params());
    let s10 = Schedule::new([s9.entries().to_vec(), vec![e10]].concat(), nid);
    let e11 = rule_entry(&s10, 11, Some(RV5_DAY + 6)).unwrap();
    // Row 11's entry: escrow's, the fee sponsors', held transfers' and the
    // control rule's keys, ascending.
    assert_eq!(e11.params, chain_tx::versions::row11_params());
    let s11 = Schedule::new([s10.entries().to_vec(), vec![e11]].concat(), nid);
    let e12 = rule_entry(&s11, 12, Some(RV5_DAY + 7)).unwrap();
    // Row 12's entry: created assets', the 6529 NFT's and its held sends'
    // keys, and importRecordsPerBlock and awardWalkDaysMax, ascending.
    assert_eq!(e12.params, chain_tx::versions::row12_params());
    let s12 = Schedule::new([s11.entries().to_vec(), vec![e12]].concat(), nid);
    let e13 = rule_entry(&s12, 13, Some(RV5_DAY + 8)).unwrap();
    // Row 13's entry: handleFixFileHash at zero and the Ethereum input's keys
    // with ethStart zero (the release's cut names the file and the start).
    assert_eq!(e13.params, chain_tx::versions::row13_params());
    let s13 = Schedule::new([s12.entries().to_vec(), vec![e13]].concat(), nid);
    let e14 = rule_entry(&s13, 14, Some(RV5_DAY + 9)).unwrap();
    assert_eq!(e14.params, chain_tx::versions::row14_params());
    let s14 = Schedule::new([s13.entries().to_vec(), vec![e14]].concat(), nid);
    let e15 = rule_entry(&s14, 15, Some(RV5_DAY + 10)).unwrap();
    assert_eq!(e15.params, chain_tx::versions::row15_params());
    let s15 = Schedule::new([s14.entries().to_vec(), vec![e15]].concat(), nid);
    let e16 = rule_entry(&s15, 16, Some(RV5_DAY + 11)).unwrap();
    // Row 16's entry: none, 3.3's no-change day.
    assert!(e16.params.is_empty());
    let s16 = Schedule::new([s15.entries().to_vec(), vec![e16]].concat(), nid);
    let e17 = rule_entry(&s16, 17, Some(RV5_DAY + 12)).unwrap();
    // Row 17's entry: delayed large payments' three keys and
    // walletCosignFromRuleVersion at 17, ascending.
    assert_eq!(e17.params, chain_tx::versions::row17_params());
    let s17 = Schedule::new([s16.entries().to_vec(), vec![e17]].concat(), nid);
    let e18 = rule_entry(&s17, 18, Some(RV5_DAY + 13)).unwrap();
    // Row 18's entry: its five keyed families' keys with approvalsContract
    // zero, maxTxWork and ethAttestWindow, ascending.
    assert_eq!(e18.params, chain_tx::versions::row18_params());
    let s18 = Schedule::new([s17.entries().to_vec(), vec![e18]].concat(), nid);
    let e19 = rule_entry(&s18, 19, Some(RV5_DAY + 14)).unwrap();
    assert_eq!(e19.params, Rules::joint_entry());
    assert_eq!(e19.params, chain_tx::versions::entry_params(19).unwrap());
    assert_ne!(e19.params, Rules::draft_entry());
    let s19 = Schedule::new([s18.entries().to_vec(), vec![e19]].concat(), nid);
    let mut es = s19.entries().to_vec();
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    for v in 20..switch {
        es.push(rule_entry(&Schedule::new(es.clone(), nid), v, Some(RV5_DAY + v - 5)).unwrap());
    }
    let why = rule_entry(&Schedule::new(es, nid), switch, Some(RV5_DAY + switch - 5)).unwrap_err();
    assert!(why.contains(&format!("no entry for rule version {switch}")), "{why}");
    assert!(rule_entry(&before, 6, Some(RV5_DAY)).unwrap_err().contains("not the next"));
}
