//! 3.2's commit rule (P61 3.2, 8.3) on each row of the first chain's
//! table: `Rules::system_commit_records`, part by part, pinned to the
//! reference's `schedule.system_commit_records` in
//! draft A, run over
//! the same rule sets: rule version 1's (`RULE_SET_V1`) and each row's
//! entry after it (`RULE_SET_V3` to `RULE_SET_V6`, then rows 7, 8 and 10's
//! entries; row 9's sets no key the rule reads), each at its rule version.
//! Under rule version 10 the pTDH row's grant scan, settle and rating scan
//! (`ptdh.commit_parts`, 1.38) and MERGE_WORK (`merges.commit_part`, 1.32)
//! each count by their own rule; and from rule version 10 the queue, the
//! most records any run writes over its item kinds within the budget and
//! the item cap (`queue_part_v10`, `queue_part`, `most_queue_records` and
//! `queue_kinds`,
//! its draft B for the queue, where the other
//! parts and the rows' totals are draft A's). From rule version 12 two
//! parts more, as the reference counts them in
//! draft C: the fence cursor's chunk
//! where the rule set runs the validator seat (`fenceCursor`,
//! `FENCE_CHUNK_WRITES` and the cursor's own record, 171), and the writes
//! the steps make at no RU (`noRuWrites`, `NO_RU_WRITES`, 16); row 12's
//! entry sets importRecordsPerBlock to 6,293, so the row counts 23,676, and
//! rows 1 to 11 count neither part. Every other part is
//! counted as before. A node refuses to start on a schedule with an
//! entry over the rule (chain-node's tests/release_schedule.rs runs the
//! release's own), so a row added to the table needs its reference figure
//! here first, and a later change to the count that adds records to a row
//! is checked against that row's margin.

use chain_tx::commit_joint::{self, JOINT_FROM};
use chain_tx::ids::{NETWORK_ID_CHAIN_1, NETWORK_ID_VALIDATOR_2 as NET};
use chain_tx::merges::commit;
use chain_tx::rules::{row11_queue_kinds, RuleSetKind, Rules, SystemCommit, DAY_MS};
use chain_tx::rules::{NO_RU_WRITES, NO_RU_WRITES_FROM, QUEUE_OWN_RULE_VERSION, ROW11_QUEUE_RULE_VERSION};
use chain_tx::schedule::{rule_entry, with_eth_start, Entry, Schedule, TEST_ETH_START};
use chain_tx::validator_seat::{FENCE_CHUNK_WRITES, FENCE_COMMIT_CAP, FENCE_WRITES_FLOOR};
use chain_tx::versions::FIRST_CHAIN;
use chain_tx::work::{ptdh, Prices};

const N0: u64 = 20_769;

/// The most records 3.2's commit rule allows a block at voteDeadlineMs
/// 17,000: 2% of it at 14.3 us a record.
const ALLOWED: u64 = 23_776;

/// The reference's parts by row, rule version 1 first: chunked, raise,
/// scan, sweep, offRoster, renewalMarks, shared, ratingScan, queue,
/// membershipDay, import, attestCleanUp, voteScan, mergeWork, grantScan +
/// settle, fenceCursor, noRuWrites; then the total. Row 12 is row 11's
/// parts with its entry's importRecordsPerBlock, 6,293, the cursor's 171
/// and the 16 writes at no RU.
const REFERENCE: [[u64; 18]; 12] = [
    [13_312, 100, 202, 47, 123, 10, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13_805],
    [13_312, 100, 202, 47, 123, 10, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13_805],
    [13_312, 100, 202, 47, 178, 10, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13_861],
    [13_312, 100, 202, 47, 178, 10, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13_861],
    [13_312, 100, 202, 47, 178, 10, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13_861],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 690, 2, 8_192, 195, 0, 0, 0, 0, 0, 23_340],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 690, 2, 7_600, 195, 523, 0, 0, 0, 0, 23_271],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 690, 2, 7_600, 195, 523, 0, 0, 0, 0, 23_271],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 690, 2, 7_600, 195, 523, 0, 0, 0, 0, 23_271],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 676, 2, 6_400, 195, 523, 401, 567 + 566, 0, 0, 23_591],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 681, 2, 6_400, 195, 523, 401, 567 + 566, 0, 0, 23_596],
    [13_312, 100, 202, 47, 178, 10, 12, 400, 681, 2, 6_293, 195, 523, 401, 567 + 566, 171, 16, 23_676],
];

/// Row 10's own-rule parts at other system budgets over row 10's rule set
/// with systemWorkBps changed: (systemWorkBps, the budget, [ratingScan,
/// queue, mergeWork, grantScan, settle]). The rating scan, MERGE_WORK and
/// the pTDH parts are the reference's, unchanged;
/// the queue is the spec's `schedule.queue_part_v10`, the most
/// records any run writes over every mix of its item kinds: at 2,000,000
/// RU a run of one kind, elsewhere up to 4 more than the better of a pure
/// run of closes and of cooldowns (706 to 710 at 2,100,000), and at 20,000
/// and 80,000 a first PROPOSAL_PURGE of 16 approvers, 52 records, and the
/// head record. The rows below 1,000 bps reproduce the functions there,
/// and 3.2's 70% rule refuses each of them for row 10's rule set (its
/// least systemWorkBps is 1,000). At 20,000 and 80,000 RU they are no
/// bound on a block: a lone first MERGE_WORK unit at matter 3 writes about
/// 22 records there, where the shapes' search counts 15.
const AT_BUDGETS: [(u16, u64, [u64; 5]); 12] = [
    (10, 20_000, [10, 53, 15, 68, 46]),
    (40, 80_000, [10, 53, 26, 68, 46]),
    (100, 200_000, [40, 68, 66, 68, 52]),
    (250, 500_000, [100, 169, 123, 139, 138]),
    (500, 1_000_000, [200, 338, 215, 281, 280]),
    (750, 1_500_000, [300, 507, 309, 424, 423]),
    (1_000, 2_000_000, [400, 676, 401, 567, 566]),
    (1_050, 2_100_000, [420, 710, 419, 594, 593]),
    (1_250, 2_500_000, [500, 845, 493, 710, 709]),
    (1_500, 3_000_000, [600, 1_014, 587, 851, 850]),
    (2_500, 5_000_000, [1_000, 1_690, 957, 1_420, 1_419]),
    (4_000, 8_000_000, [1_600, 2_703, 1_513, 2_275, 2_274]),
];

/// Entry 0 and each row's entry after it, a day apart, the Ethereum
/// input's row with a test ethStart (`TEST_ETH_START`), and each row's
/// rule set: the table's rows as a chain reaches them.
fn entries() -> Vec<Entry> {
    let last = u32::try_from(FIRST_CHAIN.len()).unwrap();
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for v in 2..=last {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(with_eth_start(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap(), &TEST_ETH_START));
    }
    es
}

fn rows() -> Vec<Rules> {
    let s = Schedule::new(entries(), NETWORK_ID_CHAIN_1);
    assert_eq!(s.check(), Vec::<String>::new(), "the table's rows hold 3.2's rules");
    (0..FIRST_CHAIN.len()).map(|i| s.rules(i).unwrap().clone()).collect()
}

/// The daily network keeps its earlier counts. The new rule applies to Chain 1.
#[test]
fn only_the_chain_accepts_the_joint_entry() {
    let mut es = entries();
    let daily = Schedule::new(es.clone(), NET);
    assert!(daily.check().iter().any(|e| e.contains("entry 18: invalid rights and allowances")));
    let joint = es.split_off(18);
    assert_eq!(joint[0].rule_version, 19);
    let prior = Schedule::new(es, NET);
    assert_eq!(prior.check(), Vec::<String>::new());
    let chain = rows();
    for (i, e) in prior.entries().iter().enumerate() {
        let r = prior.rules(i).unwrap();
        assert_eq!(r.version, e.rule_version);
        assert_eq!(r.params(), chain[i].params());
        assert_eq!(r.system_commit_records().0, chain[i].system_commit_records().0);
    }
}

/// Payments add two first units and two sets of shared records. No new
/// pool item writes more than older items that fit in the same budget.
#[test]
fn payments_fit_the_same_budget_in_both_blocks() {
    use commit_joint::Block;
    let rows = rows();
    for block in [Block::Settle, Block::Deletion] {
        let before = commit_joint::kinds(&rows[17], block);
        let after = commit_joint::kinds(&rows[18], block);
        assert_eq!(before.once, after.once);
        assert_eq!(before.merge, after.merge);
        assert_eq!(before.merge_once, after.merge_once);
        assert_eq!(before.walk, after.walk);
        let mut pool: Vec<_> = before.pool.iter().map(|i| (i.price, i.records)).collect();
        for unit in [(8_700, 3), (23_500, 8), (53_100, 13)] {
            assert!(pool.contains(&unit));
        }
        // An eight-record refund costs the same as the old five-record settle item.
        pool.remove(pool.iter().position(|&item| item == (23_500, 5)).unwrap());
        // An existing sponsor expiry writes thirteen records for less work.
        pool.push((60_500, 13));
        for records in 1..=8 {
            let price = 10_300 + 66 * 50 * records;
            let (cost, writes) = if records <= 3 { (8_700, 3) } else { (23_500, 8) };
            assert!(cost <= price && writes >= records);
            pool.push((price, records));
        }
        let mut actual: Vec<_> = after.pool.iter().map(|i| (i.price, i.records)).collect();
        pool.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, pool);
        let old = commit_joint::block_parts(&rows[17], block, false);
        let new = commit_joint::block_parts(&rows[18], block, false);
        assert_eq!(new, commit_joint::JointParts { free: old.free + 26, shared: old.shared + 5, ..old });
    }
}

#[test]
fn both_freeze_clocks_share_one_first_notice() {
    use commit_joint::Block;
    let rows = rows();
    let (old, current) = (&rows[18], &rows[19]);
    assert!(!chain_tx::actions::active(old));
    assert!(chain_tx::actions::active(current));
    for block in [Block::Settle, Block::Deletion] {
        let mut expected = commit_joint::kinds(old, block);
        // ETH_PROOF_END already covers three records for 8,700 RU.
        assert!(expected.pool.iter().any(|i| (i.price, i.records) == (8_700, 3)));
        expected.pool.push(ptdh::Item { price: 26_100, records: 2 });
        assert_eq!(commit_joint::kinds(current, block), expected);
        for opening in [false, true] {
            let mut steps = commit_joint::block_steps(old, block, opening);
            steps.free.push(("championNotice", 2));
            steps.shared.push(("championNoticeHeadsAndBuckets", 4));
            assert_eq!(commit_joint::block_steps(current, block, opening), steps);
        }
    }
}

fn parts(c: &SystemCommit) -> [u64; 17] {
    [
        c.chunked,
        c.raise,
        c.scan,
        c.sweep,
        c.off_roster,
        c.renewal_marks,
        c.shared,
        c.rating_scan,
        c.queue,
        c.membership_day,
        c.import,
        c.attest_clean_up,
        c.vote_scan,
        c.merge_work,
        c.ptdh,
        c.fence_cursor,
        c.no_ru_writes,
    ]
}

fn v1() -> &'static Prices {
    Prices::table(RuleSetKind::V1)
}

/// Each row's count is the reference's, part by part, within the rule.
/// A row added to the table fails here until its reference figure is: rows
/// 1 to 12 by the summed rule above, row 13 by the joint count
/// (`commit_joint`, P61 3.2), 8,015 at its entry's
/// values, and 8,017 in its opening block, and row 14, the market's queue
/// counted too, 8,022, and row 15 the same, 8,022:
/// the channels' settle item is sparser than the first class it joins, and
/// proposal actions add no system work. Row 16, a no-change row, is row
/// 15's rule set at its own rule version, which no gate of the count reads
/// past 13: 8,022. Row 17 opens the champions, whose daily pass adds its
/// first unit's Champion to the free part and ChampionScan to the shared
/// records, its later units sparser than the fill (`commit_joint`, as
/// champions.rs's commit count test has it): 8,024. Delayed large payments
/// and co-signing add no system work. Row 18's families add none to the
/// binding block, messaging devices two kinds no denser than the fill's:
/// 8,024, and 8,025 in its entry's block, which writes EthDeliver.
/// Row 19 adds the first deciding and reclaiming units and their shared
/// writes. Its opening block has the same count as a later one.
#[test]
fn each_rows_count_is_the_references_part_by_part() {
    let rows = rows();
    let summed: Vec<&Rules> = rows.iter().filter(|r| r.version < JOINT_FROM).collect();
    assert_eq!(summed.len(), REFERENCE.len(), "a row with no reference figure here");
    assert_eq!(rows.len(), REFERENCE.len() + 9, "rows 13 to 21 the joint rows");
    let r13 = &rows[12];
    assert_eq!((r13.version, r13.import_records_per_block, r13.award_walk_days_max), (13, 6_293, 1));
    let (total13, c13) = r13.system_commit_records();
    let got13 = (total13, c13.free, c13.fill, c13.shared, c13.no_ru_writes, c13.opening);
    assert_eq!(got13, (8_015, 280, 1_174, 22, 16, 0));
    assert_eq!(commit_joint::joint_commit_records(r13, true).0, 8_017);
    assert!(r13.commit_rule_holds());
    let r14 = &rows[13];
    assert_eq!((r14.version, r14.system_commit_records().0), (14, 8_022));
    assert_eq!(commit_joint::joint_commit_records(r14, false).0, 8_022);
    assert!(r14.commit_rule_holds());
    let r15 = &rows[14];
    assert_eq!((r15.version, r15.system_commit_records().0), (15, 8_022));
    assert_eq!(commit_joint::joint_commit_records(r15, false).0, 8_022);
    assert!(r15.commit_rule_holds());
    let r16 = &rows[15];
    assert_eq!((r16.version, r16.system_commit_records().0), (16, 8_022));
    assert_eq!(commit_joint::joint_commit_records(r16, false).0, 8_022);
    assert!(r16.commit_rule_holds());
    let r17 = &rows[16];
    assert!(r17.champions() && !r16.champions());
    assert_eq!((r17.version, r17.system_commit_records().0), (17, 8_024));
    let (_, j16) = commit_joint::joint_commit_records(r16, false);
    let (total17, j17) = commit_joint::joint_commit_records(r17, false);
    assert_eq!((total17, j17.free, j17.shared, j17.fill), (8_024, j16.free + 1, j16.shared + 1, j16.fill));
    assert!(r17.commit_rule_holds());
    let r18 = &rows[17];
    assert!(r18.devices() && r18.bridge() && r18.delivery() && !r17.devices());
    assert_eq!((r18.version, r18.system_commit_records().0), (18, 8_024));
    let (total18, j18) = commit_joint::joint_commit_records(r18, false);
    assert_eq!((total18, j18.free, j18.shared, j18.fill), (8_024, j17.free, j17.shared, j17.fill));
    assert_eq!(commit_joint::joint_commit_records(r18, true).0, 8_025, "EthDeliver in its entry's block");
    assert!(r18.commit_rule_holds());
    let r19 = &rows[18];
    assert!(r19.joint_19() && chain_tx::ai_payments::extended(r19) && chain_tx::ai_payments::index_hold(r19));
    assert_eq!((r19.version, r19.system_commit_records().0), (19, 8_055));
    let expected = commit_joint::JointParts { free: j18.free + 26, shared: j18.shared + 5, ..j18 };
    for opening in [false, true] {
        assert_eq!(commit_joint::joint_commit_records(r19, opening), (8_055, expected));
    }
    assert!(r19.commit_rule_holds());
    let notices = commit_joint::JointParts { free: expected.free + 2, shared: expected.shared + 4, ..expected };
    for (v, r) in [(20, &rows[19]), (21, &rows[20])] {
        assert_eq!((r.version, r.system_commit_records().0), (v, 8_061));
        for opening in [false, true] {
            assert_eq!(commit_joint::joint_commit_records(r, opening), (8_061, notices));
        }
        assert!(r.commit_rule_holds());
    }
    for (r, want) in summed.into_iter().zip(REFERENCE) {
        let v = r.version;
        let (total, c) = r.system_commit_records();
        assert_eq!(parts(&c)[..], want[..17], "rule version {v}");
        assert_eq!(total, want[17], "rule version {v}");
        assert_eq!(total, want[..17].iter().sum::<u64>(), "rule version {v}");
        assert!(total <= ALLOWED && r.commit_rule_holds(), "rule version {v}: {total} of {ALLOWED}");
    }
    let margins: Vec<u64> = rows.iter().map(|r| ALLOWED - r.system_commit_records().0).collect();
    assert_eq!(margins[..12], [9_971, 9_971, 9_915, 9_915, 9_915, 436, 505, 505, 505, 185, 180, 100]);
    assert_eq!(
        margins[12..],
        [15_761, 15_754, 15_754, 15_754, 15_752, 15_752, 15_721, 15_715, 15_715],
        "rows 13 to 21, jointly"
    );
    assert_eq!(rows[9].version, QUEUE_OWN_RULE_VERSION);
}

/// 23,776 is the rule's own edge at voteDeadlineMs 17,000, and row 10's
/// margin is 185 records: importRecordsPerBlock holds at most 6,585 there,
/// P61 1.38's figure, the entry's 6,400 with 185 to spare.
#[test]
fn row_10s_margin_is_the_references() {
    let r10 = rows()[9].clone();
    assert_eq!((r10.version, r10.vote_deadline_ms, r10.import_records_per_block), (10, 17_000, 6_400));
    let with = |n: u32| Rules { import_records_per_block: n, ..r10.clone() };
    assert_eq!(with(6_400).system_commit_records().0, 23_591);
    assert!(with(6_585).commit_rule_holds() && !with(6_586).commit_rule_holds());
    let (at, past) = (with(6_585).system_commit_records().0, with(6_586).system_commit_records().0);
    assert_eq!((at, past), (ALLOWED, ALLOWED + 1));
}

/// Row 12's two parts (P61 3.2 and "Identity validator seat: rule version
/// 12"): the fence cursor's chunk, `FENCE_CHUNK_WRITES`
/// and the cursor's own record, 171, where the rule set runs the seat, and
/// from rule version 12 the writes the steps make at no RU, the
/// reference's `NO_RU_WRITES`, 16. At row 11's importRecordsPerBlock,
/// 6,400, the row counts 23,783, past 23,776, so its entry sets 6,293, the
/// largest that keeps the worst block 100 under the rule, 6,400 less the
/// 107 records over 23,676. Its margin holds importRecordsPerBlock to at
/// most 6,393. The cursor's headroom (`Rules::fence_commit_writes`) is
/// 190, the cap, where row 11's values leave 179, W + 9; W, 170, is within
/// both and above the floor, 118. vectors-ptdh.json, as this tree carries
/// it, states the row's 23,676.
#[test]
fn row_12_counts_the_fence_cursor_and_the_writes_at_no_ru() {
    let rows = rows();
    let (r11, r12) = (rows[10].clone(), rows[11].clone());
    assert_eq!((r12.version, r12.vote_deadline_ms, r12.import_records_per_block), (12, 17_000, 6_293));
    assert_eq!(r12.award_walk_days_max, 1);
    assert_eq!(NO_RU_WRITES_FROM, r12.version);
    assert_eq!(
        NO_RU_WRITES,
        [("ratingScan", 1), ("tdhHistory", 2), ("faultDayBeforeFirstUnit", 1), ("membershipAfterGap", 12)]
    );
    let (total, c) = r12.system_commit_records();
    assert_eq!((c.fence_cursor, c.no_ru_writes, total), (u64::from(FENCE_CHUNK_WRITES) + 1, 16, 23_676));
    assert_eq!((FENCE_CHUNK_WRITES, FENCE_WRITES_FLOOR, FENCE_COMMIT_CAP), (170, 118, 190));
    // The writes at no RU from rule version 12 on, by the rule set's version
    // alone: row 12's rule set at version 13 counts them, at version 11 it
    // doesn't, and its fence cursor, which the seat's definition gives,
    // stays.
    let parts_at = |v: u32| Rules { version: v, ..r12.clone() }.system_commit_records().1;
    assert_eq!(parts_at(13).no_ru_writes, 16);
    let (c11, cursor) = (parts_at(11), u64::from(FENCE_CHUNK_WRITES) + 1);
    assert_eq!((c11.no_ru_writes, c11.fence_cursor), (0, cursor));
    assert!(r12.validator_seat() && !r11.validator_seat());
    assert_eq!(total, stated_figure("rule version 12's commit count"));
    let with = |n: u32| Rules { import_records_per_block: n, ..r12.clone() };
    assert_eq!(with(6_400).system_commit_records().0, 23_596 + 171 + 16);
    assert!(!with(6_400).commit_rule_holds(), "row 11's importRecordsPerBlock breaks the rule at row 12");
    assert_eq!(with(6_400).system_commit_records().0 - total, 107, "6,400 - 107 is 6,293");
    assert!(with(6_393).commit_rule_holds() && !with(6_394).commit_rule_holds());
    let (at, past) = (with(6_393).system_commit_records().0, with(6_394).system_commit_records().0);
    assert_eq!((at, past), (ALLOWED, ALLOWED + 1));
    let w = u64::from(FENCE_CHUNK_WRITES);
    assert_eq!((r11.fence_commit_writes(), r12.fence_commit_writes()), (w + 9, u64::from(FENCE_COMMIT_CAP)));
    assert!(u64::from(FENCE_WRITES_FLOOR) <= w && w <= r11.fence_commit_writes());
}

/// The figure vectors-ptdh.json states for P61 3.2 whose words start with
/// `what`, the one such figure in records.
fn stated_figure(what: &str) -> u64 {
    let path = format!("{}/vectors/spec/vectors-ptdh.json", env!("CARGO_MANIFEST_DIR"));
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let found: Vec<u64> = v["ptdhPrices"]["statedFigures"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["where"] == "P61 3.2" && f["unit"] == "records")
        .filter(|f| f["what"].as_str().is_some_and(|s| s.starts_with(what)))
        .map(|f| f["value"].as_u64().unwrap())
        .collect();
    assert_eq!(found.len(), 1, "{what}");
    found[0]
}

/// Row 10's own-rule parts at budgets from 20,000 RU to 8,000,000, each the
/// reference's: the queue, the rating scan, MERGE_WORK, and the grant scan
/// and the settle apart (`ptdh::exact_parts`).
#[test]
fn the_own_rule_parts_are_the_references_at_every_budget() {
    let r10 = rows()[9].clone();
    assert_eq!(r10.least_system_work_bps(), Some(1_000), "the rows below 1,000 bps fail 3.2's 70% rule");
    for (bps, budget, want) in AT_BUDGETS {
        let r = Rules { system_work_bps: bps, ..r10.clone() };
        assert_eq!(r.system_work_ru(), budget, "{bps}");
        let (_, c) = r.system_commit_records();
        let own = ptdh::exact_parts(v1(), budget);
        let got = [c.rating_scan, c.queue, c.merge_work, own.grant_scan, own.settle];
        assert_eq!(got, want, "systemWorkBps {bps}");
        assert_eq!((c.ptdh, own.rating_scan), (own.grant_scan + own.settle, c.rating_scan), "{bps}");
        assert_eq!(c.merge_work, commit::part(v1().read(), budget), "{bps}");
    }
}

/// The densest-unit counts these replace, at rule version 10's budget
/// (`ptdh::commit_parts`, `rating_scan_part`, 1.14's queue): each own-rule
/// part is at most its densest-unit count, and MERGE_WORK's 401 is its
/// worst shape (1.32: 4 closes with their clearings, 31 REP units and REP's
/// end, NIC's unit, the merge's own records, matter 3's unit, and the 3
/// shared).
#[test]
fn the_own_rule_parts_against_the_densest_unit_counts() {
    let p = v1();
    let own = ptdh::exact_parts(p, 2_000_000);
    assert_eq!((own.grant_scan, own.settle, own.rating_scan), (567, 566, 400));
    assert_eq!(ptdh::commit_parts(p, 2_000_000), (596, 595));
    assert_eq!(ptdh::rating_scan_part(p, 2_000_000), 410);
    let s = commit::shapes(p.read(), 2_000_000);
    assert_eq!((s.closes, s.stage_4, s.from_stage_2, s.stage_5_last), (375, 398, 398, 393));
    assert_eq!(4 * 12 + 31 * 10 + 4 + 15 + 4 + 17 + 3, commit::part(p.read(), 2_000_000));
    assert_eq!((commit::close_use(), commit::rating_use()), (27_500, 27_000));
    // The queue: a run of poll closes, 135 x 5 + 1, above HANDLE_COOLDOWN_END's
    // own run under the identity extras, 161 x 4 + 1 = 645, and 1.14's 690.
    assert_eq!((p.poll_close(), p.v6_handle_cooldown_end() + p.read()), (14_800, 12_400));
    assert_eq!(rows()[9].system_commit_records().1.queue, 135 * 5 + 1);
    assert_eq!(rows()[8].system_commit_records().1.queue, 690);
}

/// The queue's part from rule version 11, as the spec counts it at
/// the reference (`schedule.queue_part` over `queue_kinds(11)`): row
/// 10's definition and keys at rule version 11 add rule version 11's kinds
/// (`row11_queue_kinds`), so 85 ESCROW_END items of class 1, 8 records at
/// 23,500 RU, and the head record, 681, and 23,596 in all, 5 records over
/// row 10's own count, the spec's figure. Row 11, composed, counts the
/// same (`each_rows_count_is_the_references_part_by_part`).
#[test]
fn the_queue_from_rule_version_11_counts_its_kinds() {
    let r10 = rows()[9].clone();
    let r11 = Rules { version: ROW11_QUEUE_RULE_VERSION, ..r10 };
    let (total, c) = r11.system_commit_records();
    assert_eq!((c.queue, c.merge_work, c.ptdh, c.rating_scan, total), (681, 401, 567 + 566, 400, 23_596));
    assert!(r11.commit_rule_holds());
    assert_eq!(QUEUE_OWN_RULE_VERSION + 1, ROW11_QUEUE_RULE_VERSION);
    // Each kind as the spec's queue_kinds(11) gives it, (price RU, records).
    // Rule version 11's composition replaces these figures with each
    // family's own constant, and this then holds the two equal.
    let row11: Vec<(&str, u64, u64)> =
        row11_queue_kinds(v1().read(), v1().absent()).iter().map(|(n, k)| (*n, k.price, k.records)).collect();
    assert_eq!(
        row11,
        [
            ("ESCROW_END class 1", 23_500, 8),
            ("ESCROW_END class 2", 323_200, 56),
            ("PENDING_EXPIRE", 35_700, 7),
            ("SPONSOR_END", 53_100, 13),
            ("CONTROL_DUE", 376_600, 14),
        ]
    );
}

/// The item cap (systemChunkItems) and the bucket a cap-stopped run leaves,
/// as the spec's `schedule.queue_part_v10` and `queue_part` count them at
/// the reference, row 10's values with systemChunkItems changed, at
/// rule versions 10 and 11. The budget holds 161 HANDLE_COOLDOWN_END items
/// (12,400 RU), so a cap of 161 or less adds the left bucket's record; a cap
/// below the mix's count bounds the mix too: under rule version 11 at a
/// cap of 84, 80 class-1 ESCROW_END items, 3 closes and a GRANT_END,
/// 1,999,700 RU, 676 records, and the two, 678 (the spec's stated figures);
/// at a cap of 1 the densest single item, a PROPOSAL_PURGE of 16
/// approvers' 52 records (56 for a class-2 ESCROW_END under rule version
/// 11), and the two.
#[test]
fn the_queues_item_cap_is_the_specs() {
    const CAPS: [u32; 10] = [1, 2, 50, 84, 85, 86, 160, 161, 162, 1_024];
    const AT_10: [u64; 10] = [54, 106, 583, 619, 621, 624, 677, 677, 676, 676];
    const AT_11: [u64; 10] = [58, 114, 607, 678, 682, 682, 682, 682, 681, 681];
    let r10 = rows()[9].clone();
    for (v, want) in [(QUEUE_OWN_RULE_VERSION, AT_10), (ROW11_QUEUE_RULE_VERSION, AT_11)] {
        let at = |cap: u32| {
            let r = Rules { version: v, system_chunk_items: cap, ..r10.clone() };
            r.system_commit_records().1.queue
        };
        assert_eq!(CAPS.map(at), want, "rule version {v}");
    }
    assert_eq!(80 * 23_500 + 3 * 14_800 + 75_300, 1_999_700);
    assert_eq!(80 * 8 + 3 * 5 + 21 + 2, 678);
    // And from rule version 11 at other budgets (queue_part, cap 1,024).
    let at = |bps: u16| {
        let r = Rules { version: ROW11_QUEUE_RULE_VERSION, system_work_bps: bps, ..r10.clone() };
        r.system_commit_records().1.queue
    };
    assert_eq!([250, 1_050, 1_250, 4_000].map(at), [171, 715, 851, 2_724]);
}

/// The cooldown kind is the identity extras' (12,400 RU, 4 records), which
/// row 10 opens and the spec's queue_kinds takes from rule version 10;
/// without them, 1.14's (8,700 RU, 3 records) is denser: the spec's
/// `queue_part_of` over its kinds with that one in place gives 690 at row
/// 10's budget, and 173, 724 and 862 at 500,000, 2,100,000 and 2,500,000 RU.
#[test]
fn the_cooldown_kind_follows_the_identity_extras() {
    let r10 = rows()[9].clone();
    assert!(r10.identity_extras, "row 10 opens the identity extras");
    let no_extras = Rules { identity_extras: false, ..r10 };
    let at = |bps: u16| Rules { system_work_bps: bps, ..no_extras.clone() }.system_commit_records().1.queue;
    assert_eq!([1_000, 250, 1_050, 1_250].map(at), [690, 173, 724, 862]);
}

/// Past `EXACT_HUNDREDS_MAX` hundreds of budget the pTDH parts count at the
/// densest kind's rate, and past `SEARCHED_BUDGET_MAX` MERGE_WORK's shapes
/// at the densest unit's: at least the exact count just below the edge,
/// so the count never falls as the budget grows across it.
#[test]
fn past_the_searched_budgets_the_count_is_more_never_less() {
    let p = v1();
    let edge = ptdh::EXACT_HUNDREDS_MAX * 100;
    let (below, above) = (ptdh::exact_parts(p, edge), ptdh::exact_parts(p, edge + 100));
    assert!(above.grant_scan >= below.grant_scan && above.settle >= below.settle);
    assert!(above.rating_scan >= below.rating_scan);
    assert_eq!(edge, commit::SEARCHED_BUDGET_MAX);
    assert!(commit::part(p.read(), edge + 2) >= commit::part(p.read(), edge));
}

/// All extra joint assertions belong to the private profile only. Also
/// demonstrate that ordinary scheduling cannot use the same entry.
#[test]
fn isolated_post_eighteen_capacity() {
    let mut entries = chain_tx::schedule::released_through_eighteen();
    let network_id = [7; 32];
    let before = Schedule::new(entries.clone(), network_id);
    let last = entries.last().unwrap();
    let r18 = before.rules_at(last.activation_slot).unwrap();
    let day = 86_400_000_u64;
    let tick = last.activation_slot + day / u64::from(r18.slot_ms);
    let time = last.activation_time_ms + day;
    let entry = Entry::new(19, Rules::draft_entry(), tick, time);
    assert_eq!(entry.params, chain_tx::versions::row19_params());
    assert_eq!(entry.activation_time_ms, time);
    entries.push(entry);
    assert!(!Schedule::new(entries.clone(), network_id).check().is_empty());
    let private = Schedule::rule19_devnet(entries, network_id);
    assert!(private.check().is_empty());
    let r19 = private.rules_at(tick).unwrap();
    assert!(r19.private_full_19());
    assert!(r19.network() && r19.pools() && r19.wallet_delegates() && !r18.network());
    assert_eq!((r19.version, r19.system_commit_records().0), (19, 8_024));
    let prior = commit_joint::joint_commit_records(r18, false);
    assert_eq!(commit_joint::joint_commit_records(r19, false), prior);
    assert_eq!(commit_joint::joint_commit_records(r19, true), prior);
    assert_eq!(23_776 - r19.system_commit_records().0, 15_752);
    assert!(r19.commit_rule_holds());
}
