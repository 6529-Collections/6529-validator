//! 3.2's commit rule from rule version 13, counted jointly (P61 3.2 at
//! the reference, from rule version
//! 14, rule version 15 at
//! draft B and rule versions 16 and 17 at
//! draft C; the reference's
//! `joint_commit.py`): `commit_joint` against the figures 3.2 states, every
//! `jointCommit` case of `vectors-commit.json` at the pin (vendored as
//! crates/chain-exec/tests/vectors/vectors-commit.json) of a rule version
//! the table holds by part and by step, rule version 17's through row 17,
//! which opens the founder-run champions, and rule version 18's through
//! row 18, whose entry block writes EthDeliver, the cases
//! tests/not-ours-yet.tsv lists skipped;
//! the reference's unit kinds by count and by a digest of their
//! sorted (price, records) pairs, two budgets where a missing kind would
//! show, and a rule set whose maxRu has no bound. The rule sets are the
//! table's rows (row 10's and row 12's, their entries' values), with the
//! values each case names, as the reference's `vectors_commit.rules10` and
//! `rules12` build them.

use chain_tx::commit_joint::{
    self, Block, JointParts, Kinds, ETH_DELIVER_OPENING_RULE_VERSION, FIGURES, JOINT_FROM, MARKET_FROM,
    OPENING_RULE_VERSION,
};
use chain_tx::hash::{keccak256, B32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2 as NET;
use chain_tx::rules::{Rules, DAY_MS, SECTION_TXS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::versions::FIRST_CHAIN;
use chain_tx::work::ptdh::Item;
use serde_json::Value;

#[path = "common/not_ours_yet.rs"]
mod not_ours_yet;

const N0: u64 = 20_769;

/// The most records 3.2's commit rule allows a block at voteDeadlineMs
/// 17,000.
const ALLOWED: u64 = 23_776;

/// The table's rows 1 to 12, entry 0 and each row's entry after it, a day
/// apart: each row's rule set.
fn rows() -> Vec<Rules> {
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for v in 2..=12u32 {
        let day = u32::try_from(N0).unwrap() + v - 1;
        es.push(rule_entry(&Schedule::new(es.clone(), NET), v, Some(day)).unwrap());
    }
    let s = Schedule::new(es, NET);
    assert!(FIRST_CHAIN.len() >= 12);
    (0..12).map(|i| s.rules(i).unwrap().clone()).collect()
}

fn row12() -> Rules {
    let r = rows()[11].clone();
    assert_eq!((r.version, r.import_records_per_block, r.award_walk_days_max), (12, 6_293, 1));
    r
}

fn at(version: u32, cap: u16, import: u32) -> Rules {
    Rules { version, award_walk_days_max: cap, import_records_per_block: import, ..row12() }
}

/// A case's rule set by its rule version: row 12's values at that rule
/// version, as the reference's cases are, and from rule version 14 on what
/// the table's row of that rule version runs (`versions::definition`): the
/// market from row 14, and 6529 AI's paid channels from row 15, whose
/// settle item the count takes beside the queue's denser kinds; row 16
/// changes nothing; and the champions from row 17, which opens them with
/// delayed large payments and co-signing, neither of which the count reads;
/// and row 18, whose messaging devices add two kinds that move no count.
/// The first chain's switch after it (`rules::FIRST_CHAIN_SWITCH_RULE_VERSION`,
/// 20) keeps row 19's keys and definition; the count's rule version gates
/// stop at 13 but for rule version 18's entry block, and the champions' and
/// the devices' steps follow their rule set, so the two count the same.
fn rules_at(version: u32, cap: u16, import: u32) -> Rules {
    let mut r = at(version, cap, import);
    if version >= MARKET_FROM {
        r.define(chain_tx::versions::definition(version).expect("a row of the table"));
    }
    r
}

/// The rule version founder-run champions open at: row 17's.
const CHAMPIONS_FROM: u32 = chain_tx::champions::RULE_VERSION;

/// The records a case's entry block writes at slot processing: rule
/// version 13's opening step and the handle corrections' activation, 2, or
/// rule version 18's EthDeliver, 1. Another row's entry block writes none.
fn opening_records(version: u32, entry_block: bool) -> u64 {
    match (entry_block, version) {
        (true, OPENING_RULE_VERSION) => 2,
        (true, ETH_DELIVER_OPENING_RULE_VERSION) => 1,
        _ => 0,
    }
}

/// Whether a case's block writes records at slot processing
/// (`opening_records`), which `commit_joint`'s `opening` counts.
fn opens(version: u32, entry_block: bool) -> bool {
    opening_records(version, entry_block) > 0
}

/// The parts `vectors-commit.json` gives each case at the pin, in the
/// settle's block, which binds in each: free, fill, shared, noRu, sweep,
/// renewalMarks, membershipDay, fenceCursor, and the entry block's records
/// (`opening_records`). From rule version 14 the MARKET queue's first item
/// adds 6 to the free part and its head record 1 to the shared records;
/// from rule version 17 the champion pass's first unit 1 to the free part
/// and ChampionScan 1 to the shared records.
fn want(version: u32, cap: u16, opening: bool) -> [u64; 9] {
    let (free, no_ru) = if cap == 7 { (289, 29) } else { (280, 16) };
    let (free, shared) = if version >= MARKET_FROM { (free + 6, 23) } else { (free, 22) };
    let (free, shared) = if version >= CHAMPIONS_FROM { (free + 1, shared + 1) } else { (free, shared) };
    [free, 1_174, shared, no_ru, 47, 10, 2, 171, opening_records(version, opening)]
}

fn got(j: &JointParts) -> [u64; 9] {
    [j.free, j.fill, j.shared, j.no_ru, j.sweep, j.renewal_marks, j.membership_day, j.fence_cursor, j.opening]
}

/// Every case 3.2 states for rule versions 13 to 18, by its total and
/// part by part: 8,015 at row 12's entry values, 8,017 in the opening
/// block; at rule version 10's importRecordsPerBlock, 8,122 / 8,124 with
/// one-day walks and 8,144 / 8,146 with seven-day ones; at rule version
/// 14, 8,022, the MARKET queue's first item, 6, and its head record, 1,
/// beside rule version 13's 8,015; at rule version 15 8,022, in its
/// entry's block too; at rule version 16, a day with no
/// change, 8,022 again; at rule version 17, 8,024, the champion pass's
/// first unit and ChampionScan beside them, in its entry's block too; and
/// at rule version 18, 8,024, 8,025 in its entry's block, EthDeliver.
#[test]
fn rule_version_13s_cases_are_the_references_part_by_part() {
    assert_eq!(JOINT_FROM, 13);
    for &(name, v, cap, import, opening, records) in FIGURES.iter() {
        let r = rules_at(v, cap, import);
        let opening = opens(v, opening);
        let (total, j) = commit_joint::joint_commit_records(&r, opening);
        assert_eq!(total, records, "{name}");
        assert_eq!(total, j.total(), "{name}");
        assert_eq!(got(&j), want(v, cap, opening), "{name}");
        assert_eq!(j.import, u64::from(import), "{name}");
        assert!(total <= ALLOWED, "{name}");
        assert_eq!(j, commit_joint::block_parts(&r, Block::Settle, opening), "{name}: the settle's block binds");
    }
    let (n13, n13o) = (FIGURES[0].5, FIGURES[1].5);
    assert_eq!((n13, n13o), (8_015, 8_017));
    // 1,724 beside importRecordsPerBlock in the opening block (3.2).
    assert_eq!(n13o - u64::from(FIGURES[1].3), 1_724);
    // Rule version 14: the MARKET queue's first ORDER_END and its head
    // record beside rule version 13's count.
    assert_eq!(MARKET_FROM, 14);
    let n14 = FIGURES.iter().find(|f| f.0 == "ruleVersion14").unwrap().5;
    assert_eq!((n14, n14 - n13), (8_022, 7));
    // Rule version 15: no step of its own in the count, and no opening
    // records in its entry's block.
    let n15 = |name: &str| FIGURES.iter().find(|f| f.0 == name).unwrap().5;
    assert_eq!((n15("ruleVersion15"), n15("ruleVersion15Opening")), (n14, n14));
    // Rule version 16, a day with no change: none either.
    let n16 = FIGURES.iter().find(|f| f.0 == "ruleVersion16").unwrap().5;
    assert_eq!(n16, n14);
    // Rule version 17: the champion pass's first unit and ChampionScan.
    let n17 = FIGURES.iter().find(|f| f.0 == "ruleVersion17").unwrap().5;
    assert_eq!((n17, n17 - n14), (8_024, 2));
    // Its entry's block writes no EthDeliver: the listed contracts open at
    // rule version 18.
    assert_eq!(FIGURES.iter().find(|f| f.0 == "ruleVersion17Opening").unwrap().5, n17);
    // Rule version 18: no step of its own in the binding block, and
    // EthDeliver in its entry's block.
    assert_eq!(ETH_DELIVER_OPENING_RULE_VERSION, 18);
    let n18 = |name: &str| FIGURES.iter().find(|f| f.0 == name).unwrap().5;
    assert_eq!((n18("ruleVersion18"), n18("ruleVersion18Opening")), (n17, n17 + 1));
}

/// Rule version 17 (founder-run champions, proposed) adds two steps to
/// rule version 16's, as `vectors-commit.json` gives
/// its cases: `championPass`, the pass's first unit's Champion, in the
/// free part, and `championScan`, ChampionScan, among the shared records.
/// The fill and every other step stay as they are.
#[test]
fn rule_version_17_adds_the_champion_pass() {
    let steps = |v| commit_joint::block_steps(&rules_at(v, 1, 6_293), Block::Settle, false);
    let (s16, s17) = (steps(16), steps(17));
    let with = |v: &[(&'static str, u64)], step: (&'static str, u64)| {
        let mut out = v.to_vec();
        out.push(step);
        by_name(&out)
    };
    assert_eq!(by_name(&s17.free), with(&s16.free, ("championPass", 1)));
    assert_eq!(by_name(&s17.shared), with(&s16.shared, ("championScan", 1)));
    assert_eq!(s17.fill, s16.fill);
    assert_eq!((by_name(&s17.no_ru), by_name(&s17.separate)), (by_name(&s16.no_ru), by_name(&s16.separate)));
}

/// Messaging devices (row 18 opens them; P61 "Messaging devices
/// and records", "The commit rule", the draft rules lines 26349-26370 at
/// the reference) add two unit kinds and no record: over row 17's rule
/// set raised to rule version 18, `mls_devices::opened` adds a GRANT_END
/// that deletes the device record, 22 records at 79,000 RU, "one more kind
/// among the queue's in the fill" (the reference's `schedule.queue_kinds`),
/// so it sits with the queue's kinds in the pool, not after the pool's
/// other steps; and MERGE_WORK step 3's revoking unit, 6 records at 27,400
/// RU. In both blocks each list is the old one with that one kind in it,
/// nothing else moved; every step's records stay as they are and the count
/// stays 8,024 at the opening rule version, rule version 17's count; in
/// rule version 18's entry block it is the same with devices as without.
/// Without devices neither kind is there.
#[test]
fn messaging_devices_add_two_kinds_and_no_record() {
    let before = Rules { version: 18, ..rules_at(17, 1, 6_293) };
    let after = chain_tx::mls_devices::opened(before.clone());
    assert!(after.devices() && !before.devices());
    let (grant_end, revoke) = (Item { price: 79_000, records: 22 }, Item { price: 27_400, records: 6 });
    for block in [Block::Settle, Block::Deletion] {
        let (k0, k1) = (commit_joint::kinds(&before, block), commit_joint::kinds(&after, block));
        let pairs = |v: &[Item]| v.iter().map(|i| (i.price, i.records)).collect::<Vec<_>>();
        // `v` less its one `i`: the kind must be there once.
        let without = |v: &[Item], i: Item| {
            let mut out = pairs(v);
            let at = out.iter().position(|x| *x == (i.price, i.records)).expect("the kind");
            out.remove(at);
            out
        };
        assert!(!pairs(&k0.pool).contains(&(79_000, 22)) && !pairs(&k0.merge).contains(&(27_400, 6)));
        assert_eq!(without(&k1.pool, grant_end), pairs(&k0.pool), "{block:?}");
        assert_eq!(without(&k1.merge, revoke), pairs(&k0.merge), "{block:?}");
        assert_eq!((pairs(&k1.once), pairs(&k1.merge_once)), (pairs(&k0.once), pairs(&k0.merge_once)));
        assert_eq!(pairs(&k1.walk), pairs(&k0.walk));
        let steps = |r: &Rules| commit_joint::block_steps(r, block, false);
        let (s0, s1) = (steps(&before), steps(&after));
        assert_eq!(s1.fill, s0.fill, "{block:?}");
        assert_eq!((by_name(&s1.free), by_name(&s1.shared)), (by_name(&s0.free), by_name(&s0.shared)));
    }
    assert_eq!(commit_joint::joint_commit_records(&after, false).0, 8_024);
    assert_eq!(commit_joint::joint_commit_records(&before, false).0, 8_024);
    assert_eq!(commit_joint::joint_commit_records(&after, true).0, commit_joint::joint_commit_records(&before, true).0);
}

/// The vendored vectors: the file at the pin's bytes (the fixture manifest).
fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-exec/tests/vectors/vectors-commit.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The rule set a `jointCommit` case names: rule versions 10 and 11 on row
/// 10's rule set (the reference's `rules10`), 12 and 13 on row 12's (its
/// `rules12`, whose definition runs the seat) and from 14 on as `rules_at`
/// builds them, each with the case's awardWalkDaysMax and
/// importRecordsPerBlock.
fn case_rules(c: &Value) -> Rules {
    let n = |k: &str| c[k].as_u64().unwrap();
    let v = u32::try_from(n("ruleVersion")).unwrap();
    let (cap, import) =
        (u16::try_from(n("awardWalkDaysMax")).unwrap(), u32::try_from(n("importRecordsPerBlock")).unwrap());
    if v >= MARKET_FROM {
        return rules_at(v, cap, import);
    }
    let base = if v >= 12 { row12() } else { rows()[9].clone() };
    Rules { version: v, award_walk_days_max: cap, import_records_per_block: import, ..base }
}

fn by_name(v: &[(&str, u64)]) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = v.iter().map(|&(k, n)| (k.to_string(), n)).collect();
    out.sort();
    out
}

fn of_json(v: &Value) -> Vec<(String, u64)> {
    let o = v.as_object().unwrap();
    let mut out: Vec<(String, u64)> = o.iter().map(|(k, n)| (k.clone(), n.as_u64().unwrap())).collect();
    out.sort();
    out
}

/// Each `jointCommit` case of the pin's twenty-two
/// whose rule version is a row of the table, ruleVersion17 and
/// ruleVersion17Opening through row 17 and ruleVersion18 and
/// ruleVersion18Opening through row 18 (`rules_at`), the latter's entry
/// block writing the listed contracts' EthDeliver: its records, its parts,
/// and its binding block's count step by step (`byStep`), from the rule
/// set the case names. A case after the table's last row would be skipped,
/// and must be listed in tests/not-ours-yet.tsv; at the pin none is.
#[test]
fn every_joint_commit_case_is_the_references_by_step() {
    let v = vectors();
    let cases = v["jointCommit"].as_array().unwrap();
    assert_eq!(cases.len(), 22);
    assert_eq!(v["limit"].as_u64(), Some(ALLOWED));
    let last = u64::from(not_ours_yet::last_row().max(CHAMPIONS_FROM));
    let mut listed: Vec<(String, Option<u32>)> =
        not_ours_yet::of("jointCommit").into_iter().map(|r| (r.number, r.rule_version)).collect();
    let mut skipped = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let at = c["ruleVersion"].as_u64().unwrap();
        if at > last || listed.iter().any(|l| l.0 == name) {
            skipped.push((name.to_string(), Some(u32::try_from(at).unwrap())));
            continue;
        }
        let r = case_rules(c);
        let v = u32::try_from(c["ruleVersion"].as_u64().unwrap()).unwrap();
        let opening = opens(v, c["entryBlock"].as_bool().unwrap());
        assert_eq!(c["systemBudget"].as_u64(), Some(r.system_work_ru()), "{name}");
        let (total, j) = commit_joint::joint_commit_records(&r, opening);
        let b = &c["byStep"];
        assert_eq!(Some(total), c["records"].as_u64(), "{name}");
        assert_eq!(c["block"].as_str(), Some("settle"), "{name}");
        let s = commit_joint::block_steps(&r, Block::Settle, opening);
        assert_eq!(Some(s.fill), b["fill"].as_u64(), "{name}: fill");
        assert_eq!(by_name(&s.free), of_json(&b["free"]), "{name}: free");
        assert_eq!(by_name(&s.shared), of_json(&b["shared"]), "{name}: shared");
        assert_eq!(by_name(&s.no_ru), of_json(&b["noRu"]), "{name}: noRu");
        assert_eq!(by_name(&s.separate), of_json(&b["separate"]), "{name}: separate");
        let p = &c["parts"];
        let parts = [(j.free, "free"), (j.fill, "fill"), (j.shared, "shared"), (j.no_ru, "noRu")];
        for (got, key) in parts {
            assert_eq!(Some(got), p[key].as_u64(), "{name}: {key}");
        }
        assert_eq!(c["holds"].as_bool(), Some(total <= ALLOWED), "{name}");
    }
    skipped.sort();
    listed.sort();
    assert_eq!(skipped, listed, "the skipped cases are the list's, each at its rule version");
    assert!(skipped.is_empty(), "no case is skipped; rule version 18's two run by step through row 18: {skipped:?}");
}

/// No case FIGURES holds is on tests/not-ours-yet.tsv's list: a figure
/// this code states, it counts.
#[test]
fn no_figure_is_listed_as_not_ours_yet() {
    let listed: Vec<String> = not_ours_yet::of("jointCommit").into_iter().map(|r| r.number).collect();
    for f in FIGURES.iter() {
        assert!(!listed.iter().any(|n| n == f.0), "{}: in FIGURES and on not-ours-yet.tsv", f.0);
    }
}

fn digest(items: &[Item]) -> (usize, String) {
    let mut pairs: Vec<(u64, u64)> = items.iter().map(|i| (i.price, i.records)).collect();
    pairs.sort_unstable();
    let bytes: Vec<u8> = pairs.iter().flat_map(|&(p, r)| [p.to_be_bytes(), r.to_be_bytes()].concat()).collect();
    let d: B32 = keccak256(&bytes);
    (pairs.len(), d.iter().map(|x| format!("{x:02x}")).collect())
}

/// The unit kinds at rule version 13 (row 12's values) are the
/// reference's, each list by its count and the keccak256 of its sorted
/// (price, records) pairs, each 8 bytes big-endian (the reference's
/// `joint_commit._pool_kinds`, `_merge_kinds` and `_walk_kinds` at
/// draft D): 1,225 in the settle's pool and 1,224 in the deletion's, 2
/// once-a-block units in each, MERGE_WORK's 5 and its 6 once, and the
/// walk's 2.
#[test]
fn the_unit_kinds_are_the_references() {
    let r = at(13, 1, 6_293);
    let settle: Kinds = commit_joint::kinds(&r, Block::Settle);
    let deletion: Kinds = commit_joint::kinds(&r, Block::Deletion);
    let once = "e34547781cb0352e0019e05bbf7ae9a50bc0e7c7562c75559a9f4d4d5859dcb9";
    let want = [
        (digest(&settle.pool), 1_225, "f03b639805812f17143718cb7978e77b6df28b75703369aa6c2775fe0f476217"),
        (digest(&settle.once), 2, once),
        (digest(&deletion.pool), 1_224, "785a60af9776373006668eb496b98d5913cad9f4154db3b5c2b2c4778daf454d"),
        (digest(&deletion.once), 2, once),
        (digest(&settle.merge), 5, "19df000e2d894dd63247cb8e8f9d5ac76715f2bfbc0df23f872fc7f2ff0747c9"),
        (digest(&settle.merge_once), 6, "2afa678a9a6c6e875dfec37e517d81658b3478241cce45a0df08811cf05dd653"),
        (digest(&settle.walk), 2, "dca979bb3f3b7121c96aa57246f21fc975d30e8d3c58babde58ff0b53eefcae8"),
    ];
    for (i, ((n, d), count, hex)) in want.into_iter().enumerate() {
        assert_eq!((n, d.as_str()), (count, hex), "list {i}");
    }
    assert!(deletion.walk.is_empty());
}

/// Two budgets where the fill moves with the queue's RECEIPT_END and
/// ETH_PROOF_END kinds, which the summed count's queue leaves out:
/// systemWorkBps 995 (1,990,000 RU) and 1,009 (2,018,000 RU) at rule
/// version 13, the reference's fills 1,168 and 1,183 and totals 8,009 and
/// 8,024.
#[test]
fn the_fill_at_budgets_where_every_queue_kind_counts() {
    for (bps, budget, fill, total) in [(995u16, 1_990_000u64, 1_168u64, 8_009u64), (1_009, 2_018_000, 1_183, 8_024)] {
        let r = Rules { system_work_bps: bps, ..at(13, 1, 6_293) };
        assert_eq!(r.system_work_ru(), budget);
        let (n, j) = commit_joint::joint_commit_records(&r, false);
        assert_eq!((j.fill, n), (fill, total), "systemWorkBps {bps}");
    }
}

/// The switch deletion's block at rule version 13 counts 7,640, its fill
/// 827, below the settle's: the count is the settle's.
#[test]
fn the_deletion_block_counts_below_the_settles() {
    let r = at(13, 1, 6_293);
    let d = commit_joint::block_parts(&r, Block::Deletion, false);
    assert_eq!((d.total(), d.fill, d.free, d.shared, d.no_ru), (7_640, 827, 256, 18, 16));
}

/// Rule version 12's entry values counted jointly, as the reference counts
/// them for comparison (`ruleVersion12Entry`), 8,008: no clean-up of the
/// Ethereum input's and no marks' clean-up below rule version 13, and no
/// opening records at any rule version but 13 and 18: not at 14, 17, 19 or
/// the switch.
#[test]
fn below_and_after_rule_version_13() {
    let r12 = row12();
    let (total, j) = commit_joint::joint_commit_records(&r12, true);
    assert_eq!((total, j.free, j.shared, j.opening), (8_008, 274, 21, 0));
    for v in [14, 17, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        assert_eq!(commit_joint::joint_commit_records(&at(v, 1, 6_293), true).1.opening, 0, "rule version {v}");
    }
    assert_eq!(commit_joint::joint_commit_records(&at(18, 1, 6_293), true).1.opening, 1);
    assert_eq!(OPENING_RULE_VERSION, 13);
}

/// From rule version 13 `Rules::system_commit_records` is the joint count
/// as the reference's `schedule.system_commit_records` gives it, 8,015,
/// without the opening block's two; below it the summed count stays, row
/// 12's 23,676; and at a rule version this crate doesn't know, whose rule
/// set holds no awardWalkDaysMax, the summed count too.
#[test]
fn system_commit_records_counts_jointly_from_rule_version_13() {
    let r12 = row12();
    assert_eq!(r12.system_commit_records().0, 23_676);
    let r13 = at(13, 1, 6_293);
    let (total, c) = r13.system_commit_records();
    assert_eq!(total, 8_015);
    assert_eq!((c.free, c.fill, c.opening, c.shared, c.no_ru_writes, c.fence_cursor), (280, 1_174, 0, 22, 16, 171));
    assert_eq!((c.chunked, c.raise, c.scan, c.off_roster, c.queue, c.ptdh, c.merge_work), (0, 0, 0, 0, 0, 0, 0));
    let sum = c.chunked
        + c.raise
        + c.scan
        + c.sweep
        + c.off_roster
        + c.renewal_marks
        + c.shared
        + c.rating_scan
        + c.queue
        + c.membership_day
        + c.import
        + c.attest_clean_up
        + c.ptdh
        + c.vote_scan
        + c.fence_cursor
        + c.merge_work
        + c.no_ru_writes
        + c.free
        + c.fill
        + c.opening;
    assert_eq!(sum, total);
    assert!(r13.commit_rule_holds());
    let unknown = at(40, 1, 6_293);
    assert!(unknown.registered().is_empty());
    assert_eq!(unknown.system_commit_records().1.free, 0, "the summed count at a version no row names");
}

/// A rule set at rule version 13 whose TXS maxRu has no bound: the fill
/// counts at the densest kind's rate past `EXACT_HUNDREDS_MAX` hundreds of
/// budget, so the count returns at once, past the rule, and the rule set
/// faults for it rather than the check running out of memory or time.
#[test]
fn an_unbounded_max_ru_faults_not_crashes() {
    let mut r = at(13, 1, 6_293);
    r.section_caps[usize::from(SECTION_TXS) - 1].max_ru = u64::MAX;
    assert!(r.system_work_ru() / 100 > commit_joint::EXACT_HUNDREDS_MAX);
    let started = std::time::Instant::now();
    let (n, j) = r.system_commit_records();
    assert!(started.elapsed().as_secs() < 10);
    assert!(n > ALLOWED && j.fill > ALLOWED);
    assert!(!r.commit_rule_holds());
    assert!(r.faults().iter().any(|f| f.contains("system commit")), "{:?}", r.faults());
    // Just past the edge the fallback is no fewer than the exact count just
    // below it.
    let edge = |bps: u16| Rules { system_work_bps: bps, ..at(13, 1, 6_293) };
    let below = edge(5_000);
    assert!(below.system_work_ru() / 100 <= commit_joint::EXACT_HUNDREDS_MAX);
    let mut above = edge(5_000);
    above.section_caps[usize::from(SECTION_TXS) - 1].max_ru += 1_000_000;
    assert!(above.system_work_ru() / 100 > commit_joint::EXACT_HUNDREDS_MAX);
    assert!(above.system_commit_records().0 >= below.system_commit_records().0);
}

/// The joint count takes the settle's start as bounded (P61 7.5, "The start
/// from rule version 13"): every rule version the table knows from
/// `JOINT_FROM` on sets `settle_start_bounded`, and none before it does.
#[test]
fn every_joint_rule_version_runs_the_bounded_settle_start() {
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert!(switch > JOINT_FROM, "the table holds a row from JOINT_FROM");
    for v in 1..=switch {
        let d = chain_tx::versions::definition(v).unwrap();
        assert_eq!(d.settle_start_bounded, v >= JOINT_FROM, "rule version {v}");
    }
}
