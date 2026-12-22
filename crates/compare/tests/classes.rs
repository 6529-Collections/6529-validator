//! The comparison on synthetic snapshots: TDH v1.4 results computed from the
//! conformance vectors, rendered as uploads in the backend's format, then
//! altered to produce each class of difference.

mod common;

use common::*;
use compare::api::open_saved_capture;
use compare::blind::{BlindToken, KeyCycleState, KeyId, SignerStateView};
use compare::class::{AlertLevel, Basis, Cause, Class, Group, Step};
use compare::counters::{tdh_clean, CounterEvent, CycleOutcome};
use compare::engine::{compare, CompareError, CompareOptions, L4Status, LiveInput, OurSnapshot};
use compare::fetch::FetchError;
use compare::fields::Field;
use compare::legacy::{self, LegacyContext};
use compare::notes::{ClassificationNote, NoteSet, NoteStep, NoteVerifier, SignedNote};
use compare::record::{record_digest, CmpRecord, Level};
use compare::report::{CompareResult, CompareStatus, RulesField};
use compare::upload::UploadKind;
use compare::BlindError;
use std::cell::Cell;
use std::collections::BTreeSet;
use tdh_core::bignum::U256;
use tdh_core::registry::Registry;
use tdh_core::snapshot::{CycleInput, CycleOutput};
use tdh_core::types::{Collection, TokenKey, DEAD, ZERO};

const DAY: u32 = 20_737; // 2026-10-11, the vectors' cycle

fn run_compare(out: &CycleOutput, input: &CycleInput, live: &LiveInput, reg: &Registry) -> CompareResult {
    compare(&snapshot(DAY, out, input, true), None, live, &NoteSet::empty(DAY), reg, &CompareOptions::default())
        .expect("compares")
}

fn diff<'r>(r: &'r CompareResult, level: Level, key: &str) -> &'r compare::report::RecordDiff {
    r.diffs.iter().find(|d| d.level == level && d.key == key).unwrap_or_else(|| panic!("no diff for {}", key))
}

/// Set a token's raw days as the live job would write them, with its base
/// and the row's sums following.
fn set_raw(r: &mut Row, c: Collection, id: &str, raw: u64) {
    let t = r.token_mut(c, id);
    t.raw = raw;
    t.days = days(raw, t.balance);
    t.tdh = tdh_core::arith::base(t.rate_h as u128, raw as u128) as u64;
    r.resum();
}

#[test]
fn our_own_result_matches_in_every_field() {
    for v in
        ["23-identity-sums.json", "24-ages-and-counts.json", "10-boost-tiers.json", "14-consolidation-clusters.json"]
    {
        let (reg, input) = load(v);
        let out = run(&input, &reg);
        let live =
            live(DAY, input.cutoff_block, &rows(&out, UploadKind::Consolidated), &rows(&out, UploadKind::Wallet));
        let r = run_compare(&out, &input, &live, &reg);
        assert_eq!(r.status, CompareStatus::Compared, "{}", v);
        assert!(r.diffs.is_empty(), "{}: {:?}", v, r.diffs.first());
        assert!(r.is_clean() && r.alerts.is_empty(), "{}", v);
        assert_eq!(r.identity.matched, out.identities.len() as u64);
        assert_eq!(r.wallet.matched, out.wallets.len() as u64);
        assert_eq!(r.diff_count, 0);
        let t = r.totals.as_ref().unwrap();
        assert_eq!(t.ours, t.live, "{}", v);
        // L1 holds on every rendered row.
        let (li, lw) = (r.l1_identities.as_ref().unwrap(), r.l1_wallets.as_ref().unwrap());
        assert_eq!((li.consistent, lw.consistent), (li.rows, lw.rows), "{}: {:?} {:?}", v, li.examples, lw.examples);
        // Every compared field was counted; the BUG-15 fields are listed.
        let tokens = out.identities.values().map(|r| r.tokens.len()).sum::<usize>() as u64;
        let rate = r.fields.iter().find(|f| f.level == Level::Identity && f.field == Field::TokenHodlRate);
        assert_eq!(rate.map(|f| f.compared).unwrap_or(0), tokens, "{}", v);
        assert_eq!(r.excluded_fields.len(), 10);
    }
}

#[test]
fn bug15_fields_are_listed_not_compared() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let mut ids = rows(&out, UploadKind::Consolidated);
    let mut ws = rows(&out, UploadKind::Wallet);
    for r in ids.iter_mut().chain(ws.iter_mut()) {
        r.owner = [9_999, 8_888, 77, 6, 5, 4, 3, 2, 1, 1]; // owner balances at upload time (BUG-15)
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    assert!(r.diffs.is_empty() && r.is_clean());
}

/// Vector 18's holder, the NextGen #10000000049 case of 2026-10-11.
const HOLDER_18: &str = "0x00000000000000000000000000000000000000c2";

/// Vector 18 with the return in a second transaction of the same block:
/// the DEV-2 case that remains under D131. P26 §7.1 nets only within one
/// transaction, so canonical order replays both transfers and gives the
/// new acquisition (194 days); the legacy order, credit first, keeps the
/// older one (239 days, the vector's `legacy_expected`).
fn round_trip_in_two_transactions() -> (Registry, CycleInput) {
    let (reg, mut input) = load("18-erc721-round-trip.json");
    let back = input.transfers.iter_mut().find(|t| t.block == 4000 && t.log_index == 2).expect("the return");
    back.tx_index += 1;
    back.tx_hash[31] += 1;
    (reg, input)
}

#[test]
fn the_round_trip_in_one_transaction_is_no_difference() {
    // Vector 18 is the NextGen #10000000049 case of 2026-10-11: sent out and
    // back in one transaction. P26 §7.1 nets the transaction (D131), so
    // TDH v1.4 keeps the older age, 239 days, as the legacy order does
    // (legacy_expected): the live record is equal, and the DEV-2
    // difference of 2026-10-11, 2026-10-14 and 2026-10-15 is gone.
    let (reg, input) = load("18-erc721-round-trip.json");
    let out = run(&input, &reg);
    let ident = &out.identities[HOLDER_18];
    assert_eq!(ident.raw, 239);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == HOLDER_18) {
        set_raw(r, Collection::NextGen, "10000000049", 239);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    assert!(r.diffs.is_empty(), "{:?}", r.diffs.first());
    assert!(r.causes.is_empty());
    assert!(r.is_clean() && r.alerts.is_empty());
}

#[test]
fn t1_reproduces_the_live_round_trip() {
    // The round trip in two transactions of one block: the legacy order
    // keeps the older age (raw 239 days); TDH v1.4's canonical order gives
    // the new one (194).
    let (reg, input) = round_trip_in_two_transactions();
    let out = run(&input, &reg);
    let holder = HOLDER_18;
    assert_eq!(out.identities[holder].raw, 194);
    let legacy = |rows: &mut Vec<Row>| {
        for r in rows.iter_mut().filter(|r| r.key == holder) {
            set_raw(r, Collection::NextGen, "10000000049", 239);
        }
    };
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    legacy(&mut ids);
    legacy(&mut ws);
    let live = live(DAY, input.cutoff_block, &ids, &ws);
    let r = run_compare(&out, &input, &live, &reg);
    for level in [Level::Identity, Level::Wallet] {
        let d = diff(&r, level, holder);
        let c = &d.classification;
        assert_eq!(
            (c.class, &c.step, c.group, c.basis),
            (
                Class::A,
                &Step::T1Order { switches: vec!["ORDER_LEGACY".into()], bounded: false },
                Some(Group::T1),
                Basis::Reproduced
            )
        );
        // The legacy comparator decides the order (credit before debit):
        // TDH v1.4's log order is a deliberate deviation.
        assert_eq!(c.causes, vec![Cause::dev(2)]);
        assert!(d.fields.iter().any(|f| f.field == Field::TokenRaw));
        assert!(d.l1.is_empty(), "the live row is self-consistent: {:?}", d.l1);
    }
    assert_eq!(r.causes, vec![Cause::dev(2)]);
    assert!(r.is_clean() && r.alerts.is_empty());
    assert_eq!(r.t1_groups, Some((2, 2)));

    // Without the transfers there is no signature and no emulation: class D.
    let r = compare(
        &snapshot(DAY, &out, &input, false),
        None,
        &live,
        &NoteSet::empty(DAY),
        &reg,
        &CompareOptions::default(),
    )
    .unwrap();
    assert_eq!(diff(&r, Level::Identity, holder).classification.class, Class::D);
    assert_eq!(r.alerts[0].level, AlertLevel::AL1);
    assert!(!r.is_clean());

    // A live age the legacy order cannot give (238 days): the signature
    // stays a hint on a class D record.
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == holder) {
        set_raw(r, Collection::NextGen, "10000000049", 238);
    }
    let r = run_compare(&out, &input, &common::live(DAY, input.cutoff_block, &ids, &ws), &reg);
    let c = &diff(&r, Level::Identity, holder).classification;
    assert_eq!((c.class, &c.step), (Class::D, &Step::Unexplained));
    assert_eq!(c.hints.len(), 1);
    assert_eq!(c.hints[0].group, Group::T1);
    assert!(c.causes.is_empty());
}

#[test]
fn t1_needs_every_differing_token_to_have_the_signature() {
    // Vector 05's holder sells and buys in one block: memes#1 has the
    // signature, and the legacy order (credit first) keeps the copy of
    // block 1002, 40 days old (legacy_expected). c3 received memes#1 in
    // block 2000 once only: no signature.
    let (reg, input) = load("05-same-block-out-then-in.json");
    let out = run(&input, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    let c3 = "0x00000000000000000000000000000000000000c3";
    let (mut ids, ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == a1 || r.key == c3) {
        let raw = r.token_mut(Collection::Memes, "1").raw + 35;
        set_raw(r, Collection::Memes, "1", raw);
    }
    // Keep the wallet upload consistent with the identities (L1's merge).
    let mut ws2 = ws.clone();
    for r in ws2.iter_mut().filter(|r| r.key == a1 || r.key == c3) {
        *r = ids.iter().find(|i| i.key == r.key).unwrap().clone();
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws2), &reg);
    let a = &diff(&r, Level::Identity, a1).classification;
    assert_eq!((a.class, a.causes.clone()), (Class::A, vec![Cause::dev(2)]));
    assert!(matches!(a.step, Step::T1Order { .. }));
    let c = &diff(&r, Level::Identity, c3).classification;
    assert_eq!(c.class, Class::D);
    assert!(c.hints.is_empty(), "no signature, no hint");
}

/// Review probe `t1_signature_absorbs_a_balance_difference`: one extra copy
/// of a signature token was class A (DEV-2). Order inside a block cannot
/// change a balance: class D, with the signature as a hint, and AL1.
#[test]
fn a_balance_difference_is_never_t1() {
    let (reg, input) = load("05-same-block-out-then-in.json");
    let out = run(&input, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1) {
        r.token_mut(Collection::Memes, "1").balance += 1;
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for level in [Level::Identity, Level::Wallet] {
        let d = diff(&r, level, a1);
        assert!(d.fields.iter().all(|f| f.field == Field::TokenBalance));
        assert_eq!((d.classification.class, &d.classification.step), (Class::D, &Step::Unexplained));
        assert!(d.classification.causes.is_empty());
        assert_eq!(d.classification.hints[0].group, Group::T1);
    }
    assert!(!r.is_clean());
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL1));
}

/// Review probe `t1_signature_ignores_a_boost_difference`: T1 looked at
/// token fields only. The reproduction covers every field: the legacy age
/// with a boost the record's balances do not give is class D.
#[test]
fn t1_considers_every_field() {
    let (reg, input) = load("05-same-block-out-then-in.json");
    let out = run(&input, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1) {
        r.boost_h += 5;
        set_raw(r, Collection::Memes, "1", 40); // the legacy value itself
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for level in [Level::Identity, Level::Wallet] {
        let d = diff(&r, level, a1);
        assert!(d.fields.iter().any(|f| f.field == Field::Boost));
        assert!(d.fields.iter().any(|f| f.field == Field::BoostedTdh));
        assert_eq!(d.classification.class, Class::D, "{:?}", level);
    }
    // The same legacy age without the boost difference is reproduced.
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1) {
        set_raw(r, Collection::Memes, "1", 40);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    assert_eq!(diff(&r, Level::Identity, a1).classification.class, Class::A);
    assert!(r.is_clean());
}

/// T1 with a nondeterministic legacy order: cluster {c1, c2}; c2 holds two
/// copies of different ages and, in one block, moves one to c1 and sells
/// one. Log order moves the newer copy; the legacy pre-sort order is
/// unknown (BUG-2), so live may move the older. The `ORDER_LEGACY` switch
/// that reproduces it undoes DEV-2, TDH v1.4's canonical order: the causes
/// are DEV-2 and BUG-2, and the class is A (P38 §3.3.1; it was B).
#[test]
fn t1_from_the_unordered_pre_sort_is_class_a_with_bug_2() {
    let (reg, mut input) = load("16-cluster-same-block.json");
    let (c1, c2, c9) = (
        addr("0x00000000000000000000000000000000000000c1"),
        addr("0x00000000000000000000000000000000000000c2"),
        addr("0x00000000000000000000000000000000000000c9"),
    );
    let (t1, t2, t3) = (1_789_084_799u64, 1_789_948_799u64, 1_791_158_399u64);
    input.transfers = vec![
        transfer(1001, 0, 0, t1, tdh_core::types::ZERO, c2, 1, 1),
        transfer(1500, 0, 0, t2, tdh_core::types::ZERO, c2, 1, 2),
        transfer(3000, 1, 0, t3, c2, c1, 1, 3),
        transfer(3000, 2, 1, t3, c2, c9, 1, 4),
    ];
    let out = run(&input, &reg);
    let key = "0x00000000000000000000000000000000000000c1-0x00000000000000000000000000000000000000c2";
    let old_raw = tdh_core::cycle::whole_days(input.cutoff_timestamp, t1, reg.day_s.into()).unwrap();
    let new_raw = tdh_core::cycle::whole_days(input.cutoff_timestamp, t2, reg.day_s.into()).unwrap();
    assert_eq!(out.identities[key].raw as u64, new_raw, "log order moves the newer copy");
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == c1.to_string())) {
        set_raw(r, Collection::Memes, "1", old_raw);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for (level, k) in [(Level::Identity, key.to_string()), (Level::Wallet, c1.to_string())] {
        let c = &diff(&r, level, &k).classification;
        assert_eq!((c.class, c.causes.clone()), (Class::A, vec![Cause::dev(2), Cause::bug(2)]), "{:?}", level);
        assert_eq!(c.step, Step::T1Order { switches: vec!["ORDER_LEGACY".into()], bounded: false });
    }
    assert!(r.is_clean());
}

/// T1 by merging: one transaction sells a copy, buys one and sells again.
/// Live ingestion merges the two sales into one row (BUG-3), which removes
/// both older copies first; one transfer per log (DEV-1) keeps the oldest.
#[test]
fn t1_from_merged_rows_is_dev_1() {
    let (reg, mut input) = load("05-same-block-out-then-in.json");
    let (a1, o, p) = (
        addr("0x00000000000000000000000000000000000000a1"),
        addr("0x00000000000000000000000000000000000000d4"),
        addr("0x00000000000000000000000000000000000000e5"),
    );
    let (t1, t2, t3) = (1_787_356_799u64, 1_788_220_799u64, 1_791_244_799u64);
    let z = tdh_core::types::ZERO;
    input.transfers = vec![
        transfer(1001, 0, 0, t1, z, a1, 1, 1),
        transfer(1002, 0, 0, t2, z, a1, 1, 2),
        transfer(1002, 1, 1, t2, z, o, 1, 3),
        transfer(2000, 1, 0, t3, a1, p, 1, 9),
        transfer(2000, 1, 1, t3, o, a1, 1, 9),
        transfer(2000, 1, 2, t3, a1, p, 1, 9),
    ];
    let out = run(&input, &reg);
    let old = tdh_core::cycle::whole_days(input.cutoff_timestamp, t1, reg.day_s.into()).unwrap();
    let fresh = tdh_core::cycle::whole_days(input.cutoff_timestamp, t3, reg.day_s.into()).unwrap();
    assert_eq!(out.identities[&a1.to_string()].raw as u64, old);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1.to_string()) {
        set_raw(r, Collection::Memes, "1", fresh);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    let c = &diff(&r, Level::Identity, &a1.to_string()).classification;
    assert_eq!((c.class, c.causes.clone()), (Class::A, vec![Cause::dev(1), Cause::bug(3)]));
    assert_eq!(c.step, Step::T1Order { switches: vec!["MERGE_ROWS".into()], bounded: false });
}

/// T1 must reproduce every difference (the review's mutant M4 made one
/// signature token enough). Vector 05's a1 with the legacy age of its
/// signature token (reproducible) and, in both uploads, a token it never
/// moved: class D, not A.
#[test]
fn t1_needs_every_difference_reproduced() {
    let (reg, input) = load("05-same-block-out-then-in.json");
    let out = run(&input, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1) {
        set_raw(r, Collection::Memes, "1", 40);
        let mut extra = r.tokens[0].clone();
        extra.id = "999".into();
        r.tokens.push(extra);
        r.resum();
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for level in [Level::Identity, Level::Wallet] {
        let d = diff(&r, level, a1);
        assert!(d.l1.iter().all(|p| p.category() != compare::l1::Category::Structural), "{:?}", d.l1);
        assert!(d.fields.iter().any(|f| f.token.map(|t| t.1.to_string()) == Some("999".into())));
        assert_eq!(d.classification.class, Class::D, "{:?}", level);
    }
}

/// An order that debits more copies than a wallet holds (live's `splice`
/// then removes fewer, BUG-14, group T9) changes balances: never T1.
/// Cluster {c1, c2}: in one block c2 buys a copy and sends both of its
/// copies to c1. The legacy comparator sorts c2's debit first, which
/// underflows; live would show c1 with one copy. Even with live's boost
/// recomputed for that balance, the class is D.
#[test]
fn t1_does_not_replay_an_underflow() {
    let (reg, mut input) = load("16-cluster-same-block.json");
    let c = |s: &str| addr(&format!("0x00000000000000000000000000000000000000{}", s));
    let (c1, c2, c9) = (c("c1"), c("c2"), c("c9"));
    let (t1, t3) = (1_789_084_799u64, 1_791_158_399u64);
    let z = tdh_core::types::ZERO;
    input.transfers = vec![
        transfer(1001, 0, 0, t1, z, c2, 1, 1),
        transfer(1001, 1, 1, t1, z, c9, 1, 2),
        transfer(3000, 1, 0, t3, c9, c2, 1, 3),
        transfer(3000, 2, 1, t3, c2, c1, 2, 4),
    ];
    let out = run(&input, &reg);
    let key = "0x00000000000000000000000000000000000000c1-0x00000000000000000000000000000000000000c2";
    assert_eq!(out.identities[key].balance, 2);
    let old_raw = tdh_core::cycle::whole_days(input.cutoff_timestamp, t1, reg.day_s.into()).unwrap();
    // What the underflowing order publishes: c1 holds the old copy only.
    let mut held = std::collections::BTreeMap::new();
    let k = (Collection::Memes, tdh_core::bignum::U256::from_u128(1));
    held.insert(k, tdh_core::holdings::TokenValues { balance: 1, ..Default::default() });
    let beta = tdh_core::scores::boost(&held, &out.eligibility, &reg) as u64;
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == c1.to_string())) {
        r.token_mut(Collection::Memes, "1").balance = 1;
        r.boost_h = beta;
        set_raw(r, Collection::Memes, "1", old_raw);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for (level, k) in [(Level::Identity, key.to_string()), (Level::Wallet, c1.to_string())] {
        let d = diff(&r, level, &k);
        assert!(d.fields.iter().any(|f| f.field == Field::TokenBalance));
        assert_eq!(d.classification.class, Class::D, "{:?}", level);
        assert_eq!(d.classification.hints[0].group, Group::T1);
    }
}

/// Vector 16: the legacy comparator throws on this pattern, so no legacy
/// order gives a value; a difference there stays class D with the hint.
#[test]
fn t1_where_legacy_crashes_stays_d() {
    let (reg, input) = load("16-cluster-same-block.json");
    let out = run(&input, &reg);
    let key = "0x00000000000000000000000000000000000000c1-0x00000000000000000000000000000000000000c2";
    let (mut ids, ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let mut ws2 = ws.clone();
    for r in ids.iter_mut().filter(|r| r.key == key) {
        let raw = r.token_mut(Collection::Memes, "1").raw + 1;
        set_raw(r, Collection::Memes, "1", raw);
    }
    for r in ws2.iter_mut().filter(|r| r.key.ends_with("c2")) {
        let raw = r.token_mut(Collection::Memes, "1").raw + 1;
        set_raw(r, Collection::Memes, "1", raw);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws2), &reg);
    let c = &diff(&r, Level::Identity, key).classification;
    assert_eq!(c.class, Class::D);
    assert_eq!(c.hints[0].group, Group::T1);
}

type Mutation = Box<dyn Fn(&mut Row)>;

#[test]
fn one_unit_mutations_are_class_d() {
    // P38 X11 in small: every one-unit change to a compared value of a
    // live row is a difference, and none is explained; vectors 05 and 18
    // carry T1 signatures, so the order emulation runs on them too.
    for v in ["23-identity-sums.json", "05-same-block-out-then-in.json", "18-erc721-round-trip.json"] {
        let (reg, input) = load(v);
        let out = run(&input, &reg);
        let base_ids = rows(&out, UploadKind::Consolidated);
        let ws = rows(&out, UploadKind::Wallet);
        let mut mutations: Vec<Mutation> = vec![
            Box::new(|r| r.boosted_tdh += 1),
            Box::new(|r| r.tdh += 1),
            Box::new(|r| r.boost_h += 1),
            Box::new(|r| r.sums[0][0] += 1),
            Box::new(|r| r.tokens[0].balance += 1),
            Box::new(|r| r.tokens[0].rate_h += 1),
            Box::new(|r| {
                r.tokens[0].tdh += 1;
                r.resum()
            }),
            Box::new(|r| {
                r.tokens[0].raw += 1;
                r.tokens[0].days = days(r.tokens[0].raw, r.tokens[0].balance);
            }),
            Box::new(|r| {
                r.tokens.remove(0);
            }),
        ];
        mutations.push(Box::new(|r| {
            let mut t = r.tokens[0].clone();
            t.id = "999".into();
            r.tokens.push(t);
        }));
        for (i, m) in mutations.iter().enumerate() {
            for target in 0..base_ids.len() {
                if base_ids[target].tokens.is_empty() {
                    continue;
                }
                let mut ids = base_ids.clone();
                m(&mut ids[target]);
                let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
                let d = diff(&r, Level::Identity, &base_ids[target].key);
                assert_eq!(d.classification.class, Class::D, "{} mutation {} of row {}", v, i, target);
                assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL1));
                assert_eq!(r.identity.differing, 1, "mutation {}", i);
            }
        }
    }
}

/// A second implementation of P26 §8 that rounds one BASE differently:
/// it reproduces live data written that way.
struct OneBaseHigher {
    rate_h: u64,
    raw: u64,
}

impl compare::l1::ReferenceArithmetic for OneBaseHigher {
    fn base(&self, rate_h: u64, raw: u64) -> u64 {
        let b = tdh_core::arith::base(rate_h as u128, raw as u128) as u64;
        if (rate_h, raw) == (self.rate_h, self.raw) {
            b + 1
        } else {
            b
        }
    }

    fn final_tdh(&self, base: u64, beta_h: u64) -> u64 {
        tdh_core::arith::final_tdh(base, beta_h) as u64
    }
}

#[test]
fn l1_arithmetic_is_c_only_when_a_second_implementation_reproduces_live() {
    // A wallet token whose tdh is not our BASE(rate, raw), every sum and
    // final recomputed from it: only P26 §8's arithmetic disagrees.
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let ids = rows(&out, UploadKind::Consolidated);
    let mut ws = rows(&out, UploadKind::Wallet);
    let w = ws.iter_mut().find(|r| r.tokens.len() == 1).expect("a one-token wallet");
    let key = w.key.clone();
    let (rate_h, raw) = (w.tokens[0].rate_h, w.tokens[0].raw);
    w.tokens[0].tdh += 1;
    w.resum();
    let live = live(DAY, input.cutoff_block, &ids, &ws);
    // No implementation reproduces the live value: a rule outside P26 §8.
    let r = run_compare(&out, &input, &live, &reg);
    let d = diff(&r, Level::Wallet, &key);
    assert_eq!((d.classification.class, &d.classification.step), (Class::D, &Step::L1Arithmetic));
    assert!(matches!(d.l1[0], compare::l1::L1Problem::Base { .. }));
    // The second implementation reproduces it: the defect is ours.
    let reference = OneBaseHigher { rate_h, raw };
    let opts = CompareOptions { reference: Some(&reference), ..Default::default() };
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &NoteSet::empty(DAY), &reg, &opts).unwrap();
    let d = diff(&r, Level::Wallet, &key);
    assert_eq!((d.classification.class, &d.classification.step), (Class::C, &Step::L1Arithmetic));
    assert_eq!(d.classification.group, Some(Group::T8));
    assert_eq!(d.classification.causes, vec![compare::class::SHADOW_L1_ARITHMETIC]);
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL2));
    assert!(!r.alerts.iter().any(|a| a.level == AlertLevel::AL1));
    assert_eq!(r.l1_wallets.as_ref().unwrap().our_arithmetic, 1);
    // The identity rows were not changed.
    assert!(r.diffs.iter().all(|d| d.level == Level::Wallet));
}

#[test]
fn cutoff_shift_is_class_a_when_the_rerun_matches() {
    // Ours at B_N excludes block 1003's sale; the live job used block 1003.
    let (reg, full) = load("04-mid-period-transfer.json");
    let mut early = full.clone();
    early.cutoff_block = 1002;
    let mut at_live = full.clone();
    at_live.cutoff_block = 1003;
    let ours = run(&early, &reg);
    let rerun = run(&at_live, &reg);
    let live = live(DAY, 1003, &rows(&rerun, UploadKind::Consolidated), &rows(&rerun, UploadKind::Wallet));
    let s_ours = OurSnapshot { cutoff_block: 1002, ..snapshot(DAY, &ours, &early, true) };
    let s_rerun = OurSnapshot { cutoff_block: 1003, ..snapshot(DAY, &rerun, &at_live, true) };
    let r = compare(&s_ours, Some(&s_rerun), &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap();
    assert!(!r.diffs.is_empty());
    for d in &r.diffs {
        let c = &d.classification;
        assert_eq!((c.class, &c.step, c.group), (Class::A, &Step::L0Cutoff, Some(Group::T2)), "{}", d.key);
        assert_eq!(c.causes, vec![Cause::dev(3), Cause::bug(6)]);
    }
    // b2 exists only at the live block.
    assert_eq!(r.identity.only_live, 1);
    assert_eq!(r.cutoff.unwrap().rerun, Some(1003));
    assert!(r.is_clean());
    // Without the rerun the shift is reported, and the records stay D.
    let r = compare(&s_ours, None, &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("L0 needs a rerun")));
    assert!(r.diffs.iter().all(|d| d.classification.class == Class::D));
}

/// Review finding (no test of an L0 record absent on both sides): a1
/// sells everything in block 1003. At B_N = 1002 it has a record; at the
/// live block neither the rerun nor the upload has one, which is class A.
#[test]
fn cutoff_shift_explains_a_record_absent_at_the_live_block() {
    let (reg, mut full) = load("04-mid-period-transfer.json");
    for t in full.transfers.iter_mut().filter(|t| t.block == 1003) {
        t.amount = 3;
    }
    let mut early = full.clone();
    early.cutoff_block = 1002;
    let mut at_live = full.clone();
    at_live.cutoff_block = 1003;
    let ours = run(&early, &reg);
    let rerun = run(&at_live, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    assert!(ours.identities.contains_key(a1) && !rerun.identities.contains_key(a1));
    let live = live(DAY, 1003, &rows(&rerun, UploadKind::Consolidated), &rows(&rerun, UploadKind::Wallet));
    let s_ours = OurSnapshot { cutoff_block: 1002, ..snapshot(DAY, &ours, &early, true) };
    let s_rerun = OurSnapshot { cutoff_block: 1003, ..snapshot(DAY, &rerun, &at_live, true) };
    let r = compare(&s_ours, Some(&s_rerun), &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap();
    let d = diff(&r, Level::Identity, a1);
    assert_eq!((d.ours_final.is_some(), d.live_final), (true, None));
    assert_eq!((d.classification.class, &d.classification.step), (Class::A, &Step::L0Cutoff));
    assert!(r.is_clean());
}

/// L4: an identity whose upload was written with another boost (a timing
/// effect on the graph), consistent in itself, and whose later API capture
/// equals ours and not the upload.
#[test]
fn later_api_values_explain_timing() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let key = "0x00000000000000000000000000000000000000a1-0x00000000000000000000000000000000000000b2";
    let member = "0x00000000000000000000000000000000000000a1";
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == member)) {
        r.boost_h += 10;
        r.resum();
    }
    let up = ids.iter().find(|r| r.key == key).unwrap().clone();
    let ours_rec = &out.identities[key];
    assert_ne!(up.boosted_tdh, ours_rec.final_tdh as u64);
    let t = token(DAY);
    let cap = capture(&t, &[(key, ours_rec.final_tdh as u64, ours_rec.base as u64)]);
    let live = live(DAY, input.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    let d = diff(&r, Level::Identity, key);
    assert!(d.fields.iter().all(|f| !f.field.is_token()));
    assert_eq!((d.classification.class, &d.classification.step), (Class::A, &Step::L4Timing));
    assert_eq!(d.classification.causes, vec![Cause::dev(9)]);
    // Its wallet, whose differences are record-level too, inherits it.
    let w = diff(&r, Level::Wallet, member);
    assert_eq!((w.classification.class, w.classification.basis), (Class::A, Basis::Inherited));
    assert!(r.is_clean());
    // A capture for another cycle is refused at admission.
    let t41 = token(DAY + 1);
    let other = capture(&t41, &[]);
    let live2 = common::live(DAY, input.cutoff_block, &ids, &ws);
    assert!(matches!(live2.with_api_capture(&t, other, vec![]), Err(BlindError::CycleMismatch { .. })));
}

/// Review probe `l4_without_any_timing_difference`: the capture equal to
/// the upload (no timing difference at all) still gave class A. And the
/// API shows no token, so a per-token difference is never L4.
#[test]
fn l4_needs_the_capture_to_differ_from_the_upload() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let key = "0x00000000000000000000000000000000000000a1-0x00000000000000000000000000000000000000b2";
    let member = "0x00000000000000000000000000000000000000a1";
    let t = token(DAY);
    // (a) The probe: a token balance raised in both uploads; the capture
    // is the upload's own values, which here equal ours.
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == member)) {
        r.token_mut(Collection::Memes, "1").balance += 1;
    }
    let up = ids.iter().find(|r| r.key == key).unwrap().clone();
    let cap = capture(&t, &[(key, up.boosted_tdh, up.tdh)]);
    let live = live(DAY, input.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    assert_eq!(diff(&r, Level::Identity, key).classification.class, Class::D);
    assert_eq!(diff(&r, Level::Wallet, member).classification.class, Class::D);
    assert!(!r.is_clean());
    // (b) A record-level difference, the capture equal to ours and to the
    // upload: nothing vanishes against the capture that did not already.
    let (mut ids, ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == key) {
        r.boost_h += 10;
        r.resum();
    }
    let up = ids.iter().find(|r| r.key == key).unwrap().clone();
    let cap = capture(&t, &[(key, up.boosted_tdh, up.tdh)]);
    let live = common::live(DAY, input.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    assert_eq!(diff(&r, Level::Identity, key).classification.class, Class::D);
    // (c) A per-token difference whose totals the capture shows as ours,
    // and not as the upload's: the API cannot show the token, so not L4.
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == member)) {
        let raw = r.token_mut(Collection::Memes, "1").raw + 7;
        set_raw(r, Collection::Memes, "1", raw);
    }
    let o = &out.identities[key];
    let cap = capture(&t, &[(key, o.final_tdh as u64, o.base as u64)]);
    let live = common::live(DAY, input.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    let d = diff(&r, Level::Identity, key);
    assert!(d.fields.iter().any(|f| f.field.is_token()));
    assert_eq!(d.classification.class, Class::D);
    // (d) Only the boost differs, too little to move a final (b2 of vector
    // 04: base 10 at 1.00 and at 1.01). The capture equals ours, but it
    // equals the upload too: nothing vanishes that was not already equal.
    let (reg4, input4) = load("04-mid-period-transfer.json");
    let out4 = run(&input4, &reg4);
    let b2 = "0x00000000000000000000000000000000000000b2";
    let (mut ids, mut ws) = (rows(&out4, UploadKind::Consolidated), rows(&out4, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == b2) {
        r.boost_h += 1;
        r.resum();
    }
    let up = ids.iter().find(|r| r.key == b2).unwrap().clone();
    let o = &out4.identities[b2];
    assert_eq!((up.boosted_tdh, up.tdh), (o.final_tdh as u64, o.base as u64));
    let cap = capture(&t, &[(b2, o.final_tdh as u64, o.base as u64)]);
    let live = common::live(DAY, input4.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
    let r = compare(
        &snapshot(DAY, &out4, &input4, true),
        None,
        &live,
        &NoteSet::empty(DAY),
        &reg4,
        &CompareOptions::default(),
    )
    .unwrap();
    let d = diff(&r, Level::Identity, b2);
    assert_eq!(d.fields.iter().map(|f| f.field).collect::<Vec<_>>(), vec![Field::Boost]);
    assert_eq!(d.classification.class, Class::D);
    assert_eq!(diff(&r, Level::Wallet, b2).classification.class, Class::D);
}

struct SignedBy(Vec<u8>);

impl NoteVerifier for SignedBy {
    fn verify(&self, note: &SignedNote) -> Result<(), String> {
        if note.signer == self.0 && note.signature == [note.signer.clone(), b"-sig".to_vec()].concat() {
            Ok(())
        } else {
            Err("unknown signer or bad signature".into())
        }
    }
}

fn signed(note: ClassificationNote, by: &[u8]) -> SignedNote {
    SignedNote { note, signer: by.to_vec(), signature: [by.to_vec(), b"-sig".to_vec()].concat() }
}

/// A note for `key` naming exactly the two records.
fn note_for(
    level: Level,
    key: &str,
    ours: &CmpRecord,
    live: &CmpRecord,
    class: Class,
    causes: Vec<Cause>,
) -> ClassificationNote {
    ClassificationNote {
        cycle_day: DAY,
        level,
        key: key.into(),
        ours_final: Some(ours.boosted_tdh),
        live_final: Some(live.boosted_tdh),
        ours_digest: Some(record_digest(level, ours)),
        live_digest: Some(record_digest(level, live)),
        step: NoteStep::L2Substitution { switches: vec!["LIVE_CLUSTERS".into()] },
        class,
        causes,
    }
}

#[test]
fn signed_notes_classify_l2_and_l3() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    // A one-wallet identity whose live age is 3 days more, consistent in
    // both uploads: L1 holds, no node step explains it.
    let key = ids.iter().find(|r| r.wallets.len() == 1 && !r.tokens.is_empty()).unwrap().key.clone();
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == key) {
        let (c, id, raw) = (r.tokens[0].collection, r.tokens[0].id.clone(), r.tokens[0].raw + 3);
        set_raw(r, c, &id, raw);
    }
    let live = live(DAY, input.cutoff_block, &ids, &ws);
    let ours_rec = CmpRecord::from_ours(&out.identities[&key], &out.eligibility);
    let live_rec = CmpRecord::from_live(live.consolidated().by_key()[&key]);
    let r = compare(
        &snapshot(DAY, &out, &input, true),
        None,
        &live,
        &NoteSet::empty(DAY),
        &reg,
        &CompareOptions::default(),
    )
    .unwrap();
    assert!(diff(&r, Level::Identity, &key).l1.is_empty());
    let n = note_for(Level::Identity, &key, &ours_rec, &live_rec, Class::B, vec![Cause::bug(8)]);
    let notes =
        NoteSet::import(&token(DAY), &[signed(n.clone(), b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &notes, &reg, &CompareOptions::default()).unwrap();
    let d = diff(&r, Level::Identity, &key);
    assert_eq!((d.classification.class, d.classification.basis), (Class::B, Basis::Note));
    assert!(matches!(d.classification.step, Step::Note(NoteStep::L2Substitution { .. })));
    assert_eq!(r.notes_applied, 1);
    // A note for other values, or from an unknown signer, does not apply.
    let mut stale = n.clone();
    stale.live_final = Some(live_rec.boosted_tdh + 5);
    let stale = NoteSet::import(&token(DAY), &[signed(stale, b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &stale, &reg, &CompareOptions::default()).unwrap();
    assert_eq!(diff(&r, Level::Identity, &key).classification.class, Class::D);
    // Review finding: notes were bound to the finals only. A note for the
    // same finals but other per-token values does not apply.
    let mut other = live_rec.clone();
    other.tokens.values_mut().next().unwrap().raw += 1;
    let mut n2 = n.clone();
    n2.live_digest = Some(record_digest(Level::Identity, &other));
    let n2 = NoteSet::import(&token(DAY), &[signed(n2, b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &n2, &reg, &CompareOptions::default()).unwrap();
    assert_eq!(diff(&r, Level::Identity, &key).classification.class, Class::D);
    let forged = NoteSet::import(&token(DAY), &[signed(n, b"other")], &SignedBy(b"analysis".to_vec())).unwrap();
    assert_eq!(forged.rejected.len(), 1);
}

/// Review probe `note_overrides_structural_l1`: a signed note turned L1's
/// class D into A. P38 runs L1 before L2 and L3: the D stands.
#[test]
fn notes_come_after_l1() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let mut ids = rows(&out, UploadKind::Consolidated);
    let ws = rows(&out, UploadKind::Wallet);
    let key = ids[0].key.clone();
    ids[0].boosted_tdh += 1; // boosted_tdh no longer the sum of its collections
    let live = live(DAY, input.cutoff_block, &ids, &ws);
    let ours_rec = CmpRecord::from_ours(&out.identities[&key], &out.eligibility);
    let live_rec = CmpRecord::from_live(live.consolidated().by_key()[&key]);
    let mut n = note_for(Level::Identity, &key, &ours_rec, &live_rec, Class::A, vec![Cause::dev(2)]);
    n.step = NoteStep::L3Order { bounded: true };
    let notes = NoteSet::import(&token(DAY), &[signed(n, b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    assert_eq!(notes.len(), 1);
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &notes, &reg, &CompareOptions::default()).unwrap();
    let d = diff(&r, Level::Identity, &key);
    assert!(!d.l1.is_empty());
    assert_eq!((d.classification.class, &d.classification.step), (Class::D, &Step::L1Arithmetic));
    assert_eq!(r.notes_applied, 0);
}

#[test]
fn the_gate_and_cycle_checks() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let date = date_of(DAY);
    let c = render(&rows(&out, UploadKind::Consolidated), UploadKind::Consolidated, &date, input.cutoff_block);
    let w = render(&rows(&out, UploadKind::Wallet), UploadKind::Wallet, &date, input.cutoff_block);
    let t = token(DAY);
    // A token for another cycle cannot even open the files.
    let t1 = token(DAY + 1);
    assert!(matches!(try_open(&t1, &c), Err(compare::fetch::OpenError::Blind(BlindError::CycleMismatch { .. }))));
    // The uploads in the wrong slots.
    assert!(matches!(LiveInput::admit(&t, open(&t, &w), open(&t, &c)), Err(BlindError::WrongData(_))));
    // Uploads of two blocks.
    let w2 = render(&rows(&out, UploadKind::Wallet), UploadKind::Wallet, &date, input.cutoff_block + 1);
    let r = LiveInput::admit(&t, open(&t, &c), open(&t, &w2));
    assert!(matches!(r, Err(BlindError::WrongData(_))));
    // Opened with one token, admitted with another.
    assert!(matches!(LiveInput::admit(&t1, open(&t, &c), open(&t, &w)), Err(BlindError::CycleMismatch { .. })));
    // Our result for another cycle.
    let live = LiveInput::admit(&t, open(&t, &c), open(&t, &w)).unwrap();
    let mut s = snapshot(DAY, &out, &input, true);
    s.cycle_day = DAY - 1;
    let e = compare(&s, None, &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap_err();
    assert_eq!(e, CompareError::CycleMismatch { ours: DAY - 1, live: DAY });
}

#[test]
fn counters_and_statuses_from_results() {
    let (reg, input) = load("18-erc721-round-trip.json");
    let out = run(&input, &reg);
    let clean_live =
        live(DAY, input.cutoff_block, &rows(&out, UploadKind::Consolidated), &rows(&out, UploadKind::Wallet));
    let clean = run_compare(&out, &input, &clean_live, &reg);
    let mut ids = rows(&out, UploadKind::Consolidated);
    ids[0].boosted_tdh += 1;
    let dirty = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &rows(&out, UploadKind::Wallet)), &reg);
    let ev = |r: &CompareResult, day: u32| {
        let mut o = CycleOutcome::from_result(r, true, "tdh-v1.4", 0);
        o.cycle_day = day;
        CounterEvent::Cycle(o)
    };
    let h = vec![ev(&clean, 1), ev(&clean, 2), ev(&dirty, 3), ev(&clean, 4)];
    let t = tdh_clean(&h).unwrap();
    assert_eq!((t.value, t.held_at), (2, Some(3)));
    let pending = CompareResult::not_compared(DAY, CompareStatus::for_missing_upload(DAY, DAY as u64 * 86_400 + 3_600));
    assert_eq!(pending.status, CompareStatus::PendingLive);
    let h = vec![ev(&clean, 1), ev(&pending, 2), ev(&clean, 3)];
    assert_eq!(tdh_clean(&h).unwrap().value, 2);
    // A malformed upload: PARSE_FAILED, AL3, and a gap for the counter.
    let date = date_of(DAY);
    let mut text = render(&rows(&out, UploadKind::Consolidated), UploadKind::Consolidated, &date, input.cutoff_block);
    text.push('\n');
    let e = try_open(&token(DAY), &text).unwrap_err();
    let failed = CompareResult::parse_failed(DAY, &e.to_string());
    assert_eq!(failed.status, CompareStatus::ParseFailed);
    assert!(failed.alerts.iter().any(|a| a.level == AlertLevel::AL3));
    let h = vec![ev(&clean, 1), ev(&failed, 2), ev(&failed, 3), ev(&clean, 4)];
    assert_eq!(tdh_clean(&h).unwrap().value, 1);
}

#[test]
fn diff_roots_are_deterministic_and_api_totals_are_checked() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let mut ids = rows(&out, UploadKind::Consolidated);
    ids[1].tokens[0].balance += 1;
    let ws = rows(&out, UploadKind::Wallet);
    let a = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    let b = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    assert_eq!(a.diff_root, b.diff_root);
    assert_eq!(a.diff_count, 2); // the record and its one token field
    let t = token(DAY);
    let v = [
        out.totals.final_tdh as u64,
        out.totals.base as u64,
        out.totals.raw as u64,
        out.identities.len() as u64,
        out.wallets.len() as u64,
    ];
    // API totals that disagree with the uploads themselves: class D.
    let mut bad = v;
    bad[0] += 1;
    let live = live(DAY, input.cutoff_block, &rows(&out, UploadKind::Consolidated), &ws)
        .with_api_totals(&t, totals(&t, input.cutoff_block, bad), None)
        .unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    assert!(r.diffs.is_empty());
    let leaves: Vec<_> = r.leaves.iter().filter(|l| l.subject == 4).collect();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].class, Class::D.code(), "an unexplained total is a class D leaf");
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL1));
    assert!(r.warnings.iter().any(|w| w.contains("API total")));
    assert_eq!((r.totals.as_ref().unwrap().unexplained(), r.count(Class::D)), (1, 1));
    assert!(!r.is_clean());
    // An API total equal to the uploads' sum takes the worst record class:
    // D here (an unexplained age), A for a reproduced T1 difference. A
    // class D total counts like any class D difference.
    let mut aged = rows(&out, UploadKind::Consolidated);
    let (c, id, raw) = (aged[1].tokens[0].collection, aged[1].tokens[0].id.clone(), aged[1].tokens[0].raw + 3);
    set_raw(&mut aged[1], c, &id, raw);
    let up_final: u64 = aged.iter().map(|r| r.boosted_tdh).sum();
    assert_ne!(up_final, v[0]);
    let mut up = v;
    up[0] = up_final;
    up[1] = aged.iter().map(|r| r.tdh).sum();
    up[2] = aged.iter().map(|r| r.raw).sum();
    let live = common::live(DAY, input.cutoff_block, &aged, &ws)
        .with_api_totals(&t, totals(&t, input.cutoff_block, up), None)
        .unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    assert_eq!(diff(&r, Level::Identity, &aged[1].key).classification.class, Class::D);
    let l: Vec<_> = r.leaves.iter().filter(|l| l.subject == 4).collect();
    assert_eq!(l.len(), 3);
    assert!(l.iter().all(|l| l.class == Class::D.code()));
    assert_eq!(r.totals.as_ref().unwrap().by_class, [0, 0, 0, 3]);
    assert_eq!(r.count(Class::D), r.identity.by_class[3] + r.wallet.by_class[3] + 3);
    let (reg18, input18) = round_trip_in_two_transactions();
    let out18 = run(&input18, &reg18);
    let mut ids18 = rows(&out18, UploadKind::Consolidated);
    let mut ws18 = rows(&out18, UploadKind::Wallet);
    for r in ids18.iter_mut().chain(ws18.iter_mut()).filter(|r| r.key.ends_with("c2")) {
        set_raw(r, Collection::NextGen, "10000000049", 239);
    }
    let v18 = [
        ids18.iter().map(|r| r.boosted_tdh).sum::<u64>(),
        out18.totals.base as u64,
        out18.totals.raw as u64,
        out18.identities.len() as u64,
        out18.wallets.len() as u64,
    ];
    let live18 = common::live(DAY, input18.cutoff_block, &ids18, &ws18)
        .with_api_totals(&t, totals(&t, input18.cutoff_block, v18), None)
        .unwrap();
    let r = run_compare(&out18, &input18, &live18, &reg18);
    let l = r.leaves.iter().find(|l| l.subject == 4 && l.live as u64 == v18[0]).expect("a totals leaf");
    assert_eq!(l.class, Class::A.code(), "explained by the A records");
    assert!(r.is_clean());
    // AL4: a cause not seen before.
    let opts = CompareOptions { known_causes: Some(Default::default()), ..Default::default() };
    let live = common::live(DAY, input18.cutoff_block, &ids18, &ws18);
    let r = compare(&snapshot(DAY, &out18, &input18, true), None, &live, &NoteSet::empty(DAY), &reg18, &opts).unwrap();
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL4 && a.reason.contains("DEV-2")));
}

/// Review finding (the ShadowDiff leaf dropped the third decimal): a rate
/// of 3.945 against our 3.94 is committed exactly.
#[test]
fn leaves_keep_every_decimal() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let ws = rows(&out, UploadKind::Wallet);
    let ids = rows(&out, UploadKind::Consolidated);
    let date = date_of(DAY);
    let base = render(&ids, UploadKind::Consolidated, &date, input.cutoff_block);
    let ours = compare::number::Decimal::from_hundredths(ids[0].tokens[0].rate_h);
    let rate = ours.to_string();
    // The same rate with a third decimal 5.
    let third = match ours.scale {
        0 => format!("{}.005", rate),
        1 => format!("{}05", rate),
        _ => format!("{}5", rate),
    };
    let text = base.replacen(&format!("\"\"hodl_rate\"\":{},", rate), &format!("\"\"hodl_rate\"\":{},", third), 1);
    assert_ne!(text, base, "rate {} found", rate);
    let live_rate = compare::number::parse_decimal(&third).unwrap();
    assert_eq!(live_rate.scale, 3);
    let t = token(DAY);
    let w = render(&ws, UploadKind::Wallet, &date, input.cutoff_block);
    let live = LiveInput::admit(&t, open(&t, &text), open(&t, &w)).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    let leaf = r.leaves.iter().find(|l| l.subject == 3).expect("a token leaf");
    assert_eq!((leaf.shadow, leaf.live), (ours.units as i64, live_rate.units as i64));
    // Flooring to hundredths would have made them equal.
    assert_eq!(live_rate.units / 10u64.pow(live_rate.scale as u32 - 2), ours.hundredths().unwrap());
}

#[test]
fn the_rules_level() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (ids, ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let t = token(DAY);
    let e = &out.eligibility;
    let seasons: Vec<(u64, u64, u64)> =
        e.boostable.iter().map(|s| (s.id as u64, s.start as u64, s.end.unwrap() as u64)).collect();
    let n = e.eligible_memes.len() as u64;
    let with = |rules| common::live(DAY, input.cutoff_block, &ids, &ws).with_api_rules(&t, rules, None).unwrap();
    // Equal rules: nothing to report.
    let r = run_compare(&out, &input, &with(common::rules(&t, input.cutoff_block, n, &seasons)), &reg);
    let rc = r.rules.as_ref().unwrap();
    assert!(rc.diffs.is_empty() && r.is_clean());
    assert_eq!((rc.ours.block, rc.ours.eligible_memes_count), (input.cutoff_block, n));
    // Another eligible count: class D, AL1, a subject-5 leaf.
    let r = run_compare(&out, &input, &with(common::rules(&t, input.cutoff_block, n + 1, &seasons)), &reg);
    let d = &r.rules.as_ref().unwrap().diffs;
    assert_eq!((d.len(), d[0].field, d[0].classification.class), (1, RulesField::EligibleMemesCount, Class::D));
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL1));
    assert_eq!(r.leaves.iter().filter(|l| l.subject == 5).count(), 1);
    assert!(!r.is_clean() && r.count(Class::D) == 1);
    // Other season sets: class D with the T5 hint.
    let mut other = seasons.clone();
    other.push((99, 1000, 1001));
    let r = run_compare(&out, &input, &with(common::rules(&t, input.cutoff_block, n, &other)), &reg);
    let d = &r.rules.as_ref().unwrap().diffs[0];
    assert_eq!((d.field, d.classification.class), (RulesField::SeasonSets, Class::D));
    assert_eq!(d.classification.hints[0].group, Group::T5);
    // A snapshot block other than B_N and the uploads' block: D.
    let r = run_compare(&out, &input, &with(common::rules(&t, input.cutoff_block + 7, n, &seasons)), &reg);
    let d = &r.rules.as_ref().unwrap().diffs[0];
    assert_eq!((d.field, d.classification.class), (RulesField::SnapshotBlock, Class::D));
    // Rules of another cycle are refused at admission.
    let t41 = token(DAY + 1);
    let other_day = common::rules(&t41, input.cutoff_block, n, &seasons);
    let live = common::live(DAY, input.cutoff_block, &ids, &ws);
    assert!(matches!(live.with_api_rules(&t, other_day, None), Err(BlindError::CycleMismatch { .. })));
}

#[test]
fn the_rules_block_shift_is_t2() {
    // The live job's cutoff 1003, ours 1002 (vector 04): the API's rules
    // name the uploads' block, which is the cutoff shift itself (class A).
    let (reg, full) = load("04-mid-period-transfer.json");
    let mut early = full.clone();
    early.cutoff_block = 1002;
    let mut at_live = full.clone();
    at_live.cutoff_block = 1003;
    let ours = run(&early, &reg);
    let rerun = run(&at_live, &reg);
    let t = token(DAY);
    let n = rerun.eligibility.eligible_memes.len() as u64;
    let live = live(DAY, 1003, &rows(&rerun, UploadKind::Consolidated), &rows(&rerun, UploadKind::Wallet))
        .with_api_rules(&t, rules(&t, 1003, n, &[]), None)
        .unwrap();
    let s_ours = OurSnapshot { cutoff_block: 1002, ..snapshot(DAY, &ours, &early, true) };
    let s_rerun = OurSnapshot { cutoff_block: 1003, ..snapshot(DAY, &rerun, &at_live, true) };
    let r = compare(&s_ours, Some(&s_rerun), &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap();
    let d = &r.rules.as_ref().unwrap().diffs;
    assert_eq!(d[0].field, RulesField::SnapshotBlock);
    assert_eq!((d[0].classification.class, &d[0].classification.step), (Class::A, &Step::L0Cutoff));
    assert!(r.is_clean());
}

/// Verifier probe `n7`: our totals differ from the uploads' sums and from
/// the API (which equals the uploads) while every record matches. The
/// totals leaf was class D, but nothing counted it: no AL1, a clean result,
/// and `TDH_CLEAN` went on. Our total is not the sum of our records, so no
/// record difference accounts for it: class D, counted, AL1, and a hold.
#[test]
fn a_class_d_totals_leaf_is_counted() {
    let (reg, input) = load("23-identity-sums.json");
    let mut out = run(&input, &reg);
    let (ids, ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let t = token(DAY);
    let sums = [
        ids.iter().map(|r| r.boosted_tdh).sum::<u64>(),
        ids.iter().map(|r| r.tdh).sum(),
        ids.iter().map(|r| r.raw).sum(),
        ids.len() as u64,
        ws.len() as u64,
    ];
    let live = live(DAY, input.cutoff_block, &ids, &ws)
        .with_api_totals(&t, totals(&t, input.cutoff_block, sums), None)
        .unwrap();
    // Before: everything equal, clean.
    assert!(run_compare(&out, &input, &live, &reg).is_clean());
    out.totals.final_tdh += 7; // our total no longer the sum of our records
    let r = run_compare(&out, &input, &live, &reg);
    assert!(r.diffs.is_empty());
    let leaf = r.leaves.iter().find(|l| l.subject == 4).expect("a totals leaf");
    assert_eq!((leaf.class, leaf.shadow as u64, leaf.live as u64), (Class::D.code(), sums[0] + 7, sums[0]));
    assert_eq!((r.totals.as_ref().unwrap().unexplained(), r.count(Class::D)), (1, 1));
    assert!(r.alerts.iter().any(|a| a.level == AlertLevel::AL1), "{:?}", r.alerts);
    assert!(r.warnings.iter().any(|w| w.contains("our records sum to")), "{:?}", r.warnings);
    assert!(!r.is_clean());
    let held = CycleOutcome::from_result(&r, true, "tdh-v1.4", 0);
    assert_eq!(held.open_d, 1);
    let clean = CycleOutcome::from_result(&run_compare(&run(&input, &reg), &input, &live, &reg), true, "tdh-v1.4", 0);
    let ev = |mut o: CycleOutcome, day: u32| {
        o.cycle_day = day;
        CounterEvent::Cycle(o)
    };
    let h = vec![ev(clean.clone(), 1), ev(held, 2), ev(clean, 3)];
    assert_eq!(tdh_clean(&h).unwrap().held_at, Some(2));

    // With a record difference that T1 explains (class A, vector 18's round
    // trip in two transactions), an API total equal to the uploads' sum is
    // class A only while our total is the sum of our records.
    let (reg18, input18) = round_trip_in_two_transactions();
    let out18 = run(&input18, &reg18);
    let (mut ids18, mut ws18) = (rows(&out18, UploadKind::Consolidated), rows(&out18, UploadKind::Wallet));
    for r in ids18.iter_mut().chain(ws18.iter_mut()).filter(|r| r.key.ends_with("c2")) {
        set_raw(r, Collection::NextGen, "10000000049", 239);
    }
    let up18 = [
        ids18.iter().map(|r| r.boosted_tdh).sum::<u64>(),
        ids18.iter().map(|r| r.tdh).sum(),
        ids18.iter().map(|r| r.raw).sum(),
        ids18.len() as u64,
        ws18.len() as u64,
    ];
    let live18 = common::live(DAY, input18.cutoff_block, &ids18, &ws18)
        .with_api_totals(&t, totals(&t, input18.cutoff_block, up18), None)
        .unwrap();
    for (off, class) in [(0u128, Class::A), (7, Class::D)] {
        let mut o = out18.clone();
        o.totals.final_tdh += off;
        let r = run_compare(&o, &input18, &live18, &reg18);
        assert!(r.diffs.iter().all(|d| d.classification.class == Class::A));
        let leaf = r.leaves.iter().find(|l| l.subject == 4 && l.live as u64 == up18[0]).expect("the final total");
        assert_eq!(leaf.class, class.code(), "our total off by {}", off);
        assert_eq!(r.is_clean(), class == Class::A);
    }
}

/// Verifier mutant `X L4 compares boosted only`: L4 needs the capture to
/// equal both our final and our base. A capture equal to our final whose
/// base is neither ours nor the upload's explains nothing.
#[test]
fn l4_needs_the_base_to_vanish_too() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let key = "0x00000000000000000000000000000000000000a1-0x00000000000000000000000000000000000000b2";
    let member = "0x00000000000000000000000000000000000000a1";
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == member)) {
        r.boost_h += 10;
        r.resum();
    }
    let o = &out.identities[key];
    let t = token(DAY);
    for (base, class) in [(o.base as u64 + 5, Class::D), (o.base as u64, Class::A)] {
        let cap = capture(&t, &[(key, o.final_tdh as u64, base)]);
        let live = live(DAY, input.cutoff_block, &ids, &ws).with_api_capture(&t, cap, vec![]).unwrap();
        let r = run_compare(&out, &input, &live, &reg);
        assert_eq!(diff(&r, Level::Identity, key).classification.class, class, "capture base {}", base);
        assert_eq!(diff(&r, Level::Wallet, member).classification.class, class);
    }
}

/// Verifier mutant `X notes cycle check gone`: notes of another cycle
/// than the uploads' are refused by the comparison, not looked up.
#[test]
fn notes_of_another_cycle_are_refused() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let key = ids.iter().find(|r| r.wallets.len() == 1 && !r.tokens.is_empty()).unwrap().key.clone();
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == key) {
        let (c, id, raw) = (r.tokens[0].collection, r.tokens[0].id.clone(), r.tokens[0].raw + 3);
        set_raw(r, c, &id, raw);
    }
    let live = live(DAY, input.cutoff_block, &ids, &ws);
    let ours_rec = CmpRecord::from_ours(&out.identities[&key], &out.eligibility);
    let live_rec = CmpRecord::from_live(live.consolidated().by_key()[&key]);
    let mut n = note_for(Level::Identity, &key, &ours_rec, &live_rec, Class::B, vec![Cause::bug(8)]);
    n.cycle_day = DAY + 1;
    let next = NoteSet::import(&token(DAY + 1), &[signed(n, b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    assert_eq!((next.len(), next.cycle_day()), (1, DAY + 1));
    let e =
        compare(&snapshot(DAY, &out, &input, true), None, &live, &next, &reg, &CompareOptions::default()).unwrap_err();
    assert_eq!(e, CompareError::NotesCycle { notes: DAY + 1, live: DAY });
    // No notes at all, whatever cycle the empty set names, compares.
    assert!(compare(
        &snapshot(DAY, &out, &input, true),
        None,
        &live,
        &NoteSet::empty(DAY + 1),
        &reg,
        &CompareOptions::default()
    )
    .is_ok());
}

/// Verifier mutant `X rerun cycle unchecked`: a rerun at the upload's
/// block but for another cycle is not used for L0.
#[test]
fn a_rerun_of_another_cycle_is_not_used() {
    let (reg, full) = load("04-mid-period-transfer.json");
    let mut early = full.clone();
    early.cutoff_block = 1002;
    let mut at_live = full.clone();
    at_live.cutoff_block = 1003;
    let ours = run(&early, &reg);
    let rerun = run(&at_live, &reg);
    let live = live(DAY, 1003, &rows(&rerun, UploadKind::Consolidated), &rows(&rerun, UploadKind::Wallet));
    let s_ours = OurSnapshot { cutoff_block: 1002, ..snapshot(DAY, &ours, &early, true) };
    for (day, used) in [(DAY - 1, false), (DAY, true)] {
        let s_rerun = OurSnapshot { cutoff_block: 1003, ..snapshot(day, &rerun, &at_live, true) };
        let r =
            compare(&s_ours, Some(&s_rerun), &live, &NoteSet::empty(DAY), &reg, &CompareOptions::default()).unwrap();
        assert_eq!(r.cutoff.unwrap().rerun, if used { Some(1003) } else { None }, "rerun of cycle {}", day);
        let want = if used { Class::A } else { Class::D };
        assert!(r.diffs.iter().all(|d| d.classification.class == want), "rerun of cycle {}", day);
        assert_eq!(r.warnings.iter().any(|w| w.contains("L0 was not run")), !used);
    }
}

/// The cluster {c1, c2} of vector 16 with its own transfers.
fn cluster_case(transfers: Vec<tdh_core::types::Transfer>) -> (Registry, CycleInput, CycleOutput) {
    let (reg, mut input) = load("16-cluster-same-block.json");
    input.transfers = transfers;
    let out = run(&input, &reg);
    (reg, input, out)
}

fn c(s: &str) -> tdh_core::types::Address {
    addr(&format!("0x00000000000000000000000000000000000000{}", s))
}

const C12: &str = "0x00000000000000000000000000000000000000c1-0x00000000000000000000000000000000000000c2";

/// T1 with BUG-1 (P26: "rows from other cluster wallets (including their
/// sales) sort before the matching purchase ... If X had an older copy, that
/// copy's age is moved instead"): c2 holds an old copy and, in one block,
/// buys one from c9 and forwards one to c1. Log order forwards the new
/// copy. Computing c1, the legacy comparator sorts c2's debit first, so c1
/// gets the old copy, and the identity counts the old age twice. The order
/// is determined (DEV-2), and every reproducing order needs the inversion
/// (BUG-1): class A with DEV-2 and BUG-1. (Verifier finding `BUG-1 never
/// asserted`.)
#[test]
fn t1_with_the_inverted_comparator_names_bug_1() {
    let (t1, t2, t3) = (1_789_084_799u64, 1_789_948_799u64, 1_791_158_399u64);
    let (reg, input, out) = cluster_case(vec![
        transfer(1001, 0, 0, t1, ZERO, c("c2"), 1, 1),
        transfer(1500, 0, 0, t2, ZERO, c("c9"), 1, 2),
        transfer(3000, 1, 0, t3, c("c9"), c("c2"), 1, 3),
        transfer(3000, 2, 1, t3, c("c2"), c("c1"), 1, 4),
    ]);
    let old = tdh_core::cycle::whole_days(input.cutoff_timestamp, t1, reg.day_s.into()).unwrap();
    let fresh = tdh_core::cycle::whole_days(input.cutoff_timestamp, t3, reg.day_s.into()).unwrap();
    assert_ne!(old, fresh);
    assert_eq!(out.identities[C12].raw as u64, old + fresh, "log order forwards the new copy");
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().filter(|r| r.key == C12) {
        set_raw(r, Collection::Memes, "1", 2 * old);
    }
    for r in ws.iter_mut().filter(|r| r.key == c("c1").to_string()) {
        set_raw(r, Collection::Memes, "1", old);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for (level, k) in [(Level::Identity, C12.to_string()), (Level::Wallet, c("c1").to_string())] {
        let cl = &diff(&r, level, &k).classification;
        assert_eq!((cl.class, cl.causes.clone()), (Class::A, vec![Cause::dev(2), Cause::bug(1)]), "{:?}", level);
        assert_eq!(cl.step, Step::T1Order { switches: vec!["ORDER_LEGACY".into()], bounded: false });
    }
    assert!(r.is_clean());
}

/// T1 with BUG-2 and BUG-1 together: as above, but c2 holds two copies
/// and, in the same block, also sells one. The two debits from c2 are equal
/// for the comparator, so their order is the unknown pre-sort (BUG-2), and
/// every order sorts them before c2's purchase (BUG-1): DEV-2, BUG-1 and
/// BUG-2, class A.
#[test]
fn t1_with_an_unordered_pre_sort_and_the_inverted_comparator() {
    let (t1, t2, t3) = (1_789_084_799u64, 1_789_948_799u64, 1_791_158_399u64);
    let (reg, input, out) = cluster_case(vec![
        transfer(1001, 0, 0, t1, ZERO, c("c2"), 1, 1),
        transfer(1500, 0, 0, t2, ZERO, c("c2"), 1, 2),
        transfer(1500, 1, 1, t2, ZERO, c("c9"), 1, 3),
        transfer(3000, 1, 0, t3, c("c9"), c("c2"), 1, 4),
        transfer(3000, 2, 1, t3, c("c2"), c("c1"), 1, 5),
        transfer(3000, 3, 2, t3, c("c2"), c("c8"), 1, 6),
    ]);
    let days = |t: u64| tdh_core::cycle::whole_days(input.cutoff_timestamp, t, reg.day_s.into()).unwrap();
    let (old, mid, fresh) = (days(t1), days(t2), days(t3));
    assert_eq!(out.identities[C12].raw as u64, old + fresh);
    // Either legacy order explains a live value; both need the inversion.
    for c1_raw in [old, mid] {
        let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
        for r in ids.iter_mut().filter(|r| r.key == C12) {
            set_raw(r, Collection::Memes, "1", old + c1_raw);
        }
        for r in ws.iter_mut().filter(|r| r.key == c("c1").to_string()) {
            set_raw(r, Collection::Memes, "1", c1_raw);
        }
        let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
        for (level, k) in [(Level::Identity, C12.to_string()), (Level::Wallet, c("c1").to_string())] {
            let cl = &diff(&r, level, &k).classification;
            assert_eq!(
                (cl.class, cl.causes.clone()),
                (Class::A, vec![Cause::dev(2), Cause::bug(1), Cause::bug(2)]),
                "{:?} with c1 at {} days",
                level,
                c1_raw
            );
        }
    }
}

/// Verifier mutant `X legacy sinks allowed`: a sink identity is never
/// emulated. DEAD receives two burns in one block (a pattern the order
/// cannot change); the same pattern into an ordinary wallet is reproduced.
#[test]
fn t1_never_runs_on_a_sink() {
    let (reg, mut input) = load("05-same-block-out-then-in.json");
    let (t1, t3) = (1_787_356_799u64, 1_791_244_799u64);
    let (a, b, w) = (c("a1"), c("b1"), c("c3"));
    input.transfers = vec![
        transfer(1001, 0, 0, t1, ZERO, a, 2, 1),
        transfer(1001, 1, 1, t1, ZERO, b, 2, 2),
        // One log per position, in transaction order (P26 §3.1).
        transfer(2000, 1, 1, t3, a, DEAD, 1, 3),
        transfer(2000, 2, 2, t3, b, DEAD, 1, 4),
        transfer(2000, 3, 3, t3, a, w, 1, 5),
        transfer(2000, 4, 4, t3, b, w, 1, 6),
    ];
    let out = run(&input, &reg);
    let ctx = LegacyContext {
        transfers: &input.transfers,
        cutoff_block: input.cutoff_block,
        cutoff_timestamp: input.cutoff_timestamp,
        clusters: &out.clusters,
        elig: &out.eligibility,
        reg: &reg,
    };
    let sig: BTreeSet<TokenKey> = [(Collection::Memes, U256::from_u128(1))].into_iter().collect();
    for (who, emulated) in [(DEAD, false), (w, true)] {
        let rec = &out.identities[&who.to_string()];
        assert_eq!(rec.balance, 2);
        let live = CmpRecord::from_ours(rec, &out.eligibility);
        let got = legacy::reproduce(&ctx, Level::Identity, &rec.tokens, &rec.wallets, &live, &sig);
        assert_eq!(got.is_some(), emulated, "{}", who);
    }
}

/// Verifier probe `n5`: the legacy age of a signature token together with
/// a rate the registry does not give (a T4 cause) is not T1.
#[test]
fn t1_does_not_absorb_a_rate_difference() {
    let (reg, input) = load("05-same-block-out-then-in.json");
    let out = run(&input, &reg);
    let a1 = "0x00000000000000000000000000000000000000a1";
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == a1) {
        r.token_mut(Collection::Memes, "1").rate_h += 1;
        set_raw(r, Collection::Memes, "1", 40);
    }
    let r = run_compare(&out, &input, &live(DAY, input.cutoff_block, &ids, &ws), &reg);
    for level in [Level::Identity, Level::Wallet] {
        let d = diff(&r, level, a1);
        assert!(d.fields.iter().any(|f| f.field == Field::TokenHodlRate), "{:?}", d.fields);
        assert_eq!(d.classification.class, Class::D, "{:?}: {:?}", level, d.classification);
    }
}

/// Cycle `DAY` voted LATE in the window of `DAY + 1`; `DAY + 1` closed or
/// not as the test sets it.
struct LateView {
    next_closed: Cell<bool>,
}

impl SignerStateView for LateView {
    fn node_keys(&self) -> Result<Vec<KeyId>, String> {
        Ok(vec![[9; 32]])
    }

    fn key_state(&self, _key: &KeyId, day: u32) -> Result<KeyCycleState, String> {
        Ok(match day {
            d if d < DAY => KeyCycleState::Voted,
            DAY => KeyCycleState::VotedLate { window_day: DAY + 1 },
            d if d == DAY + 1 && self.next_closed.get() => KeyCycleState::Voted,
            _ => KeyCycleState::Open,
        })
    }
}

/// Verifier probes `n1` and `n1b`, end to end. Cycle `DAY` was signed LATE
/// in `DAY + 1`'s window. While `DAY + 1` is open, its token cannot read
/// the API's current values (they are `DAY + 1`'s): no capture, so the
/// comparison runs without L4, says "L4 unavailable", and raises no alert
/// for it. Once `DAY + 1` is closed, the same token captures and L4 runs.
#[test]
fn a_late_cycle_is_compared_without_l4_while_its_day_is_open() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let key = "0x00000000000000000000000000000000000000a1-0x00000000000000000000000000000000000000b2";
    let member = "0x00000000000000000000000000000000000000a1";
    for r in ids.iter_mut().filter(|r| r.key == key).chain(ws.iter_mut().filter(|r| r.key == member)) {
        r.boost_h += 10;
        r.resum();
    }
    let view = LateView { next_closed: Cell::new(false) };
    let t = BlindToken::issue(&view, DAY).unwrap();
    assert_eq!(t.signed_in_day(), DAY + 1);
    let date = date_of(DAY);
    let c = render(&ids, UploadKind::Consolidated, &date, input.cutoff_block);
    let w = render(&ws, UploadKind::Wallet, &date, input.cutoff_block);
    let admitted = LiveInput::admit(&t, open(&t, &c), open(&t, &w)).unwrap();
    let o = &out.identities[key];
    let page = format!(
        r#"{{"count":1,"page":1,"next":null,"data":[{{"consolidation_key":"{}","boosted_tdh":{},"unboosted_tdh":{}}}]}}"#,
        key, o.final_tdh, o.base
    );
    let read_at = (DAY as u64 + 1) * 86_400 + 7_200;
    let refused = match open_saved_capture(&t, read_at, &[page.as_bytes()]) {
        Err(FetchError::Blind(e)) => e,
        other => panic!("{:?}", other.map(|c| c.rows().len())),
    };
    assert_eq!(refused, BlindError::CurrentDayOpen { token: DAY, current: DAY + 1, key: [9; 32] });
    // Only that refusal is "L4 unavailable".
    let stale = BlindError::StaleToken { token: DAY, current: DAY + 2 };
    assert_eq!(admitted.clone().with_l4_unavailable(&t, &stale).unwrap_err(), stale);
    let other_cycle = BlindError::CurrentDayOpen { token: DAY - 1, current: DAY, key: [9; 32] };
    assert!(admitted.clone().with_l4_unavailable(&t, &other_cycle).is_err());
    let live = admitted.clone().with_l4_unavailable(&t, &refused).unwrap();
    // A cycle recorded without L4 takes no capture afterwards, and the
    // reverse.
    let any_capture = capture(&token(DAY), &[]);
    assert!(matches!(live.clone().with_api_capture(&t, any_capture.clone(), vec![]), Err(BlindError::WrongData(_))));
    let captured = admitted.clone().with_api_capture(&t, any_capture, vec![]).unwrap();
    assert!(matches!(captured.with_l4_unavailable(&t, &refused), Err(BlindError::WrongData(_))));
    let r = run_compare(&out, &input, &live, &reg);
    assert!(matches!(&r.l4, L4Status::Unavailable { reason } if reason.starts_with("L4 unavailable for cycle")));
    assert!(r.warnings.iter().any(|w| w.starts_with("L4 unavailable")));
    assert_eq!(diff(&r, Level::Identity, key).classification.class, Class::D, "no L4, so unexplained");
    // The alerts are the class D records', nothing about the gate.
    assert_eq!(r.alerts.len(), 1);
    assert_eq!(r.alerts[0].level, AlertLevel::AL1);
    assert!(!r.alerts[0].reason.contains("L4"));
    // Day DAY + 1 closed: the same token reads, and L4 explains the record.
    view.next_closed.set(true);
    let cap = open_saved_capture(&t, read_at, &[page.as_bytes()]).unwrap();
    let live = admitted.with_api_capture(&t, cap, vec![]).unwrap();
    let r = run_compare(&out, &input, &live, &reg);
    assert!(matches!(r.l4, L4Status::Captured { identities: 1, .. }));
    assert_eq!(diff(&r, Level::Identity, key).classification.step, Step::L4Timing);
    assert!(r.is_clean());
}

/// A total that the record differences account for takes their class and
/// counts in it, like any difference: class C here. A one-wallet identity's
/// token base is one more than ours in both uploads; L1 attributes the
/// wallet record to our arithmetic (a second implementation reproduces
/// it), and a signed note classifies the identity record C as well.
#[test]
fn a_totals_leaf_counts_in_the_records_class() {
    let (reg, input) = load("23-identity-sums.json");
    let out = run(&input, &reg);
    let (mut ids, mut ws) = (rows(&out, UploadKind::Consolidated), rows(&out, UploadKind::Wallet));
    let key =
        ids.iter().find(|r| r.wallets.len() == 1 && r.tokens.len() == 1).expect("a one-token identity").key.clone();
    let mut probe = None;
    for r in ids.iter_mut().chain(ws.iter_mut()).filter(|r| r.key == key) {
        probe = Some((r.tokens[0].rate_h, r.tokens[0].raw));
        r.tokens[0].tdh += 1;
        r.resum();
    }
    let (rate_h, raw) = probe.unwrap();
    let sums = [
        ids.iter().map(|r| r.boosted_tdh).sum::<u64>(),
        ids.iter().map(|r| r.tdh).sum(),
        ids.iter().map(|r| r.raw).sum(),
        ids.len() as u64,
        ws.len() as u64,
    ];
    let t = token(DAY);
    let live = live(DAY, input.cutoff_block, &ids, &ws)
        .with_api_totals(&t, totals(&t, input.cutoff_block, sums), None)
        .unwrap();
    let ours_rec = CmpRecord::from_ours(&out.identities[&key], &out.eligibility);
    let live_rec = CmpRecord::from_live(live.consolidated().by_key()[&key]);
    let n = note_for(Level::Identity, &key, &ours_rec, &live_rec, Class::C, vec![compare::class::SHADOW_L1_ARITHMETIC]);
    let notes = NoteSet::import(&t, &[signed(n, b"analysis")], &SignedBy(b"analysis".to_vec())).unwrap();
    let reference = OneBaseHigher { rate_h, raw };
    let opts = CompareOptions { reference: Some(&reference), ..Default::default() };
    let r = compare(&snapshot(DAY, &out, &input, true), None, &live, &notes, &reg, &opts).unwrap();
    assert_eq!(r.diffs.len(), 2);
    assert!(r.diffs.iter().all(|d| d.classification.class == Class::C), "{:?}", r.diffs);
    let leaves: Vec<_> = r.leaves.iter().filter(|l| l.subject == 4).collect();
    assert!(!leaves.is_empty() && leaves.iter().all(|l| l.class == Class::C.code()));
    let k = leaves.len() as u64;
    assert_eq!(r.totals.as_ref().unwrap().by_class, [0, 0, k, 0]);
    assert_eq!(r.count(Class::C), 2 + k);
    assert_eq!(r.alerts.len(), 1);
    assert_eq!(
        (r.alerts[0].level, r.alerts[0].reason.clone()),
        (AlertLevel::AL2, format!("{} class C difference(s)", 2 + k))
    );
    assert!(!r.is_clean());
}
