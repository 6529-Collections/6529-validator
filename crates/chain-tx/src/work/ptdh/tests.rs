//! P65 section 12's prices: each figure the prices lane hands the design
//! lead (its calculator prints the same),
//! and each operation's admission against its worst case, the worst case
//! written out read by read from P65's text rather than from the formulas
//! under test.

use super::*;
use crate::ptdh_ops::{grantee, PtdhGrantee};
use crate::rules::{RuleSetKind, Rules, PTDH_MAX_VOTES_PER_VOTER, PTDH_MIN_MAX_TX_WORK};

fn p() -> &'static Prices {
    Prices::table(RuleSetKind::V1)
}

const READ: u64 = 3_700;
const ABSENT: u64 = 2_400;
const SIG: u64 = 90_000;
const PER_BYTE: u64 = 50;
const ENVELOPE_BYTES: u64 = 236;
const POLICY: u64 = 48_264;
const WALLET_ENVELOPE: u64 = 25_700;
const SESSION_ENVELOPE: u64 = 27_000;

/// A transaction's most ruUsed: one signature, a policy, the envelope's and
/// the handler's new state.
fn ru_used(op_work: u64, bytes: u64) -> u64 {
    op_work + SIG + PER_BYTE * (ENVELOPE_BYTES + bytes) + POLICY
}

/// A record's size from its CE field widths: a 2-byte family before the
/// key's, 4 bytes of family and schema before the value's, 64 of overhead.
fn size(key: &[u64], value: &[u64]) -> u64 {
    2 + key.iter().sum::<u64>() + 4 + value.iter().sum::<u64>() + 64
}

#[test]
fn the_envelopes_are_the_waves_rows() {
    // A wallet: five present reads and three absent; a session key: six and
    // two (P61 5.4, rule version 7's prices).
    let p = p();
    assert_eq!(WALLET_ENVELOPE, 5 * p.read() + 3 * p.absent());
    assert_eq!(SESSION_ENVELOPE, 6 * p.read() + 2 * p.absent());
    assert_eq!((WALLET_ENVELOPE, SESSION_ENVELOPE), (25_700, 27_000));
}

/// pTDH's envelopes are the waves row's as its opWork rows count them:
/// GROUP_CREATE is a wallet's envelope and 20,000 of compute, VOTE_SET a
/// session key's, 14 reads and 25,000 (P61 5.4, rule version 7's prices).
/// A change to the waves row's envelope, such as a read the fee's payer
/// adds, moves these, and pTDH's prices and fits must move with it (P65
/// 12).
#[test]
fn the_envelopes_are_row_7s_op_work() {
    let rules = Rules::ptdh_preview([7; 32]);
    let p = rules.prices();
    let work = |c| crate::work::base_op_work_at(c, p).unwrap();
    assert_eq!(work(crate::ops::code::GROUP_CREATE), super::WALLET_ENVELOPE + 20_000);
    assert_eq!(work(crate::ops::code::VOTE_SET), super::SESSION_ENVELOPE + 14 * p.read() + 25_000);
}

/// The units' prices the prices lane hands the design lead, by k.
#[test]
fn the_unit_prices() {
    let p = p();
    let price = |u: Unit| u.price(p);
    let row = |k| {
        let units = (activation(k, false), activation(k, true), release(k), end(k, true), walked(k));
        (price(units.0), price(units.1), price(units.2), price(units.3), price(units.4))
    };
    assert_eq!(row(0), (19_000, 27_800, 50_300, 50_300, 17_300));
    assert_eq!(row(1), (23_300, 32_100, 63_700, 63_700, 21_400));
    assert_eq!(row(2), (27_500, 36_400, 77_200, 77_200, 25_500));
    assert_eq!(row(4), (36_100, 44_900, 104_100, 104_100, 33_700));
    assert_eq!(row(8), (53_200, 62_000, 158_000, 158_000, 50_100));
    assert_eq!(
        (price(skip()), price(walk_skipped()), price(check(16, 0)), price(check(16, 64))),
        (9_500, 13_300, 88_900, 901_700)
    );
    // recompute()'s own figures, beside the check: 64 keys read, one of
    // them over T and written. The scan charges a check that recomputes
    // at check(w, narrowKeys), a write a key, as its room counts it.
    assert_eq!(price(check(16, 0)) + price(recompute(64, 1)), 861_400);
    assert_eq!(
        (price(queue_check()), price(take_entry()), price(end_entry()), price(gone_entry())),
        (17_100, 17_300, 5_700, 17_100)
    );
    // The rating scan's reduced rating by case: none, a viaGrant, a live
    // pTDH grant.
    let rated = |v, l| (price(rating_reduced(p, v, l)), rating_reduced(p, v, l).writes);
    assert_eq!((rated(false, false), rated(true, false), rated(true, true)), ((40_500, 8), (44_600, 8), (50_000, 10)));
    // Phase 2 passing a grantor checked already.
    assert_eq!(price(grantor_skipped()), 13_300);
    // Phase 3 passing a grant over.
    assert_eq!(price(lent_passed()), 21_000);
    // A step's first unit in a block adds PtdhScan, Meta and VoteScan.
    assert_eq!(price(block_start()), 12_100);
}

#[test]
fn record_sizes_follow_p65_section_3() {
    // PtdhScope: refs, flags, four lists of a 4-byte count each.
    assert_eq!(size(&[32], &[4, 1, 4, 4, 4, 4]), SCOPE_BYTES);
    assert_eq!(size(&[32], &[4, 1, 4, 4, 4, 4, 8 * 32]), SCOPE_BYTES + 8 * SCOPE_ITEM_BYTES);
    // PtdhGrant: grantor, granteeKind, grantee, scopeId, amount, held, three
    // used, endDay, status, votesEnded, settleDay, cutDay, listIndex.
    assert_eq!(size(&[32], &[32, 1, 32, 32, 8, 8, 8, 8, 8, 4, 1, 1, 4, 4, 4]), GRANT_BYTES);
    assert_eq!(size(&[32, 4], &[32]), GRANT_AT_BYTES);
    assert_eq!(size(&[1, 32, 32], &[]), BY_GRANTEE_BYTES);
    // PtdhOut: amount, held, grants, narrowIndex, waveId, reduceDay, reduceDen.
    assert_eq!(size(&[32, 1, 32], &[8, 8, 4, 4, 32, 4, 8]), OUT_BYTES);
    assert_eq!(size(&[1, 32, 1, 32], &[8, 4]), IN_BYTES);
    // PtdhHolder: thirteen uint64, grantsOut, narrowKeys, inKeys,
    // receivingMask, grantorAt, checkedDay.
    assert_eq!(size(&[1, 32], &[8 * 13, 4, 4, 4, 2, 4, 4]), HOLDER_BYTES);
    assert_eq!(size(&[32, 4], &[1, 32]), NARROW_AT_BYTES);
    assert_eq!(size(&[1, 4, 4], &[32]), LIST_BYTES);
    assert_eq!(size(&[1, 4], &[4]), LIST_COUNT_BYTES);
    assert_eq!(size(&[4], &[32]), GRANTOR_AT_BYTES);
}

/// The units' reads, read by read from P65 3 and 8.
#[test]
fn the_units_read_what_p65_names() {
    for k in 0..=SCOPE_ITEMS_CEILING {
        // The SETTLE entry, grant, scope, grantee's holder, k In; a wallet's
        // AddressBinding and its identity's holder.
        assert_eq!(activation(k, false).reads, 4 + k);
        assert_eq!(activation(k, true).reads, 6 + k);
        // PtdhGrantAt's last and the grant it moves; per key PtdhNarrowAt's
        // last and the Out it moves; PtdhGrantorAt's last and the holder it
        // moves; PtdhReduce, LentCut and the head LentCutAt.
        let deletion = 2 + 2 * k + 2 + 3;
        // The SETTLE entry, grant, scope, grantor's holder, k Out.
        assert_eq!(release(k).reads, 4 + k + deletion);
        for wallet in [false, true] {
            let w = u64::from(wallet);
            // A lapse of an ACTIVE grant: its entry, grant, scope, grantee's
            // holder, k In, grantor's holder, k Out, the SETTLE count; a
            // wallet's two. A cut's: PtdhGrantAt's entry and PtdhReduce in
            // place of the entry; a lent-vote cut's, PtdhGrantAt's entry,
            // LentCut and the head LentCutAt. A PENDING grant's deletion: its
            // entry, the grant, scope, grantor's holder, k Out and the
            // deletion.
            let lapse = 1 + 1 + 1 + 1 + k + 1 + k + 1 + 2 * w;
            let cut = lapse + 2;
            let pending = 1 + 1 + 1 + 1 + k + deletion;
            assert_eq!(end(k, wallet).reads, lapse.max(cut).max(pending), "k {k} wallet {wallet}");
            assert_eq!(end(k, wallet).reads, 3 * k + 11);
        }
        // PtdhReduce, PtdhGrantAt's entry, the grant, its scope, k Out.
        assert_eq!(walked(k).reads, 4 + k);
    }
    // A skip's entry and grant; a walk skip's PtdhReduce, entry and grant;
    // the queue check's PtdhReduce, DayQueue, its head entry and
    // GroupQueue; a grantor skip's PtdhReduce, entry and holder; a grant
    // phase 3 passes, LentCut, the head LentCutAt, the entry, the grant and
    // its scope.
    assert_eq!((skip().reads, walk_skipped().reads, queue_check().reads), (2, 3, 4));
    assert_eq!((grantor_skipped().reads, lent_passed().reads), (3, 5));
    assert_eq!((take_entry().reads, end_entry().reads, gone_entry().reads), (4, 1, 4));
    // PtdhScan, Meta and VoteScan, once a block.
    assert_eq!(block_start().reads, 3);
    // The check's PtdhReduce, entry, holder, Principal, 16 BoundAt entries,
    // TdhDay and SignerChange; three a narrow key for the recompute.
    assert_eq!(check(16, 64).reads, 6 + 16 + 3 * 64);
}

#[test]
fn every_unit_fits_the_system_budget() {
    // The recompute runs in one unit, so its most must leave the budget.
    let p = p();
    let budget = 2_000_000;
    assert!(check(MAX_WALLETS_CEILING, NARROW_SCOPES_CEILING).price(p) < budget);
    for k in 0..=SCOPE_ITEMS_CEILING {
        assert!(end(k, true).price(p) < budget && release(k).price(p) < budget);
    }
}

/// PTDH_GRANT's worst case, check by check (P65 10 and 4), for a shape and
/// a state.
fn grant_worst(s: &GrantShape, new_grantor: bool) -> u64 {
    let p = p();
    let n = s.grantees();
    let k = s.narrow;
    let mut present = 0;
    let mut absent = 0;
    present += 1; // check 1: PtdhReduce
    present += 3; // check 1 under P69's lent-cut queue: PtdhScan, LentCut, the head LentCutAt
    present += 1; // check 2: Meta
    present += s.items; // check 3: a Decision, Wave or Category an item
    present += n; // check 5: a Principal or AddressBinding a grantee
    present += 1 + k; // check 6: g's PtdhHolder, each narrow key's Out
    present += s.budget_families + MAX_WALLETS_CEILING; // check 7: RaterBudget, cap(g)
    present += s.decision_keys; // check 7: Out[WAVE(w_d)]

    // A new grantor has no PtdhNarrowAt entry to walk; another holds at
    // most 64, less the scope's keys, which are new.
    let walk = if !(s.decision && s.walks) || new_grantor { 0 } else { 64 - k };
    if s.decision {
        present += 1 + 3 * walk; // SignerChange[g], the walk
        present += 2; // VoteScan and the SETTLE count, for D
    }
    present += 1; // PtdhScope
    if s.end_day {
        present += 1; // the LAPSE count
    }
    if new_grantor {
        absent += 1; // the new PtdhGrantorAt entry; PtdhScan is check 1's
    }
    absent += k; // each new PtdhNarrowAt entry
    let entries = u64::from(s.decision) + u64::from(s.end_day);
    absent += n * (3 + entries); // the grant, PtdhGrantAt, PtdhByGrantee, its SETTLE and LAPSE entries
    let compute = GRANT_COMPUTE
        + s.items * GRANT_ITEM_COMPUTE
        + walk * WALK_ENTRY_COMPUTE
        + n * (GRANT_GRANTEE_COMPUTE + entries * GRANT_ENTRY_COMPUTE);
    let units = |wallet: bool| {
        let mut u = 0;
        if s.decision {
            u += activation(k, wallet).price(p);
        }
        if s.end_day {
            u += end(k, wallet).price(p);
            if s.decision {
                u += release(k).price(p);
            }
        }
        u
    };
    let prepaid = s.principals * units(false) + s.wallets * units(true);
    let mut bytes = SCOPE_BYTES + SCOPE_ITEM_BYTES * s.items + k * (OUT_BYTES + NARROW_AT_BYTES);
    bytes += n * (GRANT_BYTES + GRANT_AT_BYTES + BY_GRANTEE_BYTES);
    if new_grantor {
        bytes += HOLDER_BYTES + GRANTOR_AT_BYTES;
    }
    if s.decision {
        bytes += LIST_COUNT_BYTES + n * (LIST_BYTES + k * IN_BYTES) + (n + s.wallets) * HOLDER_BYTES;
    }
    if s.end_day {
        bytes += LIST_COUNT_BYTES + n * LIST_BYTES;
        if s.decision {
            bytes += n * (LIST_BYTES + LIST_COUNT_BYTES);
        }
    }
    let op = WALLET_ENVELOPE + present * READ + absent * ABSENT + compute + prepaid;
    ru_used(op, bytes)
}

fn shapes() -> Vec<GrantShape> {
    let mut out = Vec::new();
    for (items, narrow, decision_keys, budget_families, decision, walks) in [
        (1, 1, 0, 0, true, true),   // WAVE
        (1, 1, 1, 0, true, false),  // DECISION
        (0, 0, 0, 0, true, true),   // DECISIONS
        (0, 0, 0, 3, true, true),   // UNLIMITED
        (0, 0, 0, 1, false, false), // REP
        (3, 0, 0, 3, false, false), // categories and repWaves
        (8, 8, 7, 3, true, true),   // a WAVE and 7 DECISION keys with every budget family
        (8, 8, 8, 2, true, false),  // 8 DECISION keys
    ] {
        for end_day in [false, true] {
            for (principals, wallets) in [(1, 0), (0, 1), (25, 25), (52, 0), (0, 128)] {
                out.push(GrantShape {
                    principals,
                    wallets,
                    items,
                    narrow,
                    decision_keys,
                    budget_families,
                    decision,
                    walks,
                    end_day,
                });
            }
        }
    }
    out
}

#[test]
fn ptdh_grant_admission_covers_its_worst_case() {
    let p = p();
    for s in shapes() {
        let (op, bytes) = s.admission(p, PER_BYTE);
        let worst = grant_worst(&s, true).max(grant_worst(&s, false));
        assert_eq!(ru_used(op, bytes), worst, "{s:?}");
    }
}

/// The owner's case (P65 5): a WAVE scope, identity grantees, one amount,
/// and the end day owner rule R2 gives every grant. Its bound at
/// `OWNER_CASE_FIT` grantees fits the floor, and one more does not. Without
/// an end day the case fit 52.
#[test]
fn the_owner_case_fits_at_20_grantees_with_an_end_day() {
    let p = p();
    let shape = |n, end_day| GrantShape {
        principals: n,
        items: 1,
        narrow: 1,
        decision: true,
        walks: true,
        end_day,
        ..GrantShape::default()
    };
    let bound = |n, end_day| {
        let (op, bytes) = shape(n, end_day).admission(p, PER_BYTE);
        ru_used(op, bytes)
    };
    assert_eq!((bound(OWNER_CASE_FIT, true), bound(OWNER_CASE_FIT + 1, true)), (5_812_594, 6_048_224));
    assert!(
        bound(OWNER_CASE_FIT, true) <= PTDH_MIN_MAX_TX_WORK && bound(OWNER_CASE_FIT + 1, true) > PTDH_MIN_MAX_TX_WORK
    );
    // The worse state is a grantor already at 63 narrow keys.
    assert!(grant_worst(&shape(21, true), false) > grant_worst(&shape(21, true), true));
    // The pTDH row's entry is the fit, 0.98% under the floor.
    assert_eq!(PTDH_MIN_MAX_TX_WORK - bound(20, true), 57_406);
    assert_eq!(crate::ptdh::ENTRY.iter().find(|(k, _)| *k == 0x0680), Some(&(0x0680, u128::from(OWNER_CASE_FIT))));
    // Without R2's end day the case fit 52.
    assert_eq!((bound(52, false), bound(53, false)), (5_784_824, 5_875_064));
}

/// From rule version 11 (3.2 [11]), signed by a passkey wallet with its own
/// policy (`rules::PASSKEY_POLICY_WALLET_WORK`): the owner's case at
/// maxGranteesPerTx, `OWNER_CASE_FIT` grantees, with the end day owner rule
/// R2 gives every grant, 5,905,834 at stateRuPerByte 50, grows by 27,271 a
/// step of stateRuPerByte (its 27,035 state bytes and the envelope's 236),
/// faster than [11]'s floor's 1,509. It fits the floor at every s up to the
/// cap, 51 (`rules::ROW11_MAX_STATE_RU_PER_BYTE`), 27,258 under it there;
/// at 52, which the cap refuses, it would still fit by 1,496, and it passes
/// the floor from 53.
#[test]
fn the_owner_case_fits_rule_version_11_up_to_its_cap() {
    use crate::rules::{PASSKEY_POLICY_WALLET_WORK, ROW11_MAX_STATE_RU_PER_BYTE};
    let p = p();
    let owner = GrantShape {
        principals: OWNER_CASE_FIT,
        items: 1,
        narrow: 1,
        decision: true,
        walks: true,
        end_day: true,
        ..GrantShape::default()
    };
    let at = |s: u32| {
        let (op, bytes) = owner.admission(p, u64::from(s));
        op + SIG + u64::from(s) * (ENVELOPE_BYTES + bytes) + POLICY + PASSKEY_POLICY_WALLET_WORK
    };
    let floor = |s: u32| {
        let mut r = Rules::v1([7; 32]);
        r.state_ru_per_byte = s;
        r.row11_min_max_tx_work()
    };
    assert_eq!((at(1), at(50), at(51)), (4_569_555, 5_905_834, 5_933_105));
    assert_eq!((floor(1), floor(50), floor(51)), (5_960_000, 5_960_000, 5_960_363));
    assert_eq!(at(51) - at(50), 27_271, "faster than the floor's 1,509 a step");
    assert!((1..=ROW11_MAX_STATE_RU_PER_BYTE).all(|s| at(s) <= floor(s)));
    assert_eq!(floor(ROW11_MAX_STATE_RU_PER_BYTE) - at(ROW11_MAX_STATE_RU_PER_BYTE), 27_258);
    // Past the cap: it would fit at 52 and pass the floor from 53.
    assert_eq!((floor(52) - at(52), at(53) - floor(53)), (1_496, 24_266));
}

/// work's admission reads a body's shape: the owner's case as a body.
#[test]
fn admission_reads_a_grant_body() {
    let rules = Rules::ptdh_preview([7; 32]);
    let body = crate::ptdh_ops::PtdhGrant {
        scope: crate::ptdh_ops::GrantScope { waves: vec![[9; 32]], ..Default::default() },
        end_day: 0,
        grantees: (0..52u8).map(|i| PtdhGrantee { kind: grantee::PRINCIPAL, id: [i + 1; 32] }).collect(),
        amounts: vec![10_000],
    };
    let shape = GrantShape::of(&body);
    assert_eq!(
        shape,
        GrantShape { principals: 52, items: 1, narrow: 1, decision: true, walks: true, ..GrantShape::default() }
    );
    let op = crate::ops::Op::PtdhGrant(Box::new(body));
    let (want_op, want_bytes) = shape.admission(rules.prices(), PER_BYTE);
    assert_eq!(super::super::admission_op_work(&op, &rules), Some(want_op));
    assert_eq!(super::super::handler_bound_bytes_under(&op, &rules), want_bytes);
}

/// PTDH_REVOKE's worst grant, read by read: an ACTIVE grant with a decision
/// family and a wallet grantee and the release it queues, or a PENDING
/// grant's deletion through the meter.
#[test]
fn ptdh_revoke_admission_covers_its_worst_case() {
    let p = p();
    for k in 0..=SCOPE_ITEMS_CEILING {
        // The grant, AddressBinding, scope, grantee's holder, k In, the
        // identity's holder, grantor's holder, k Out; the SETTLE entry new.
        let active_reads = 1 + 1 + 1 + 1 + k + 1 + 1 + k;
        let active = active_reads * READ + ABSENT + release(k).price(p);
        // The grant, AddressBinding, scope, grantor's holder, k Out; GrantAt's
        // last and the moved grant, k NarrowAt last and moved Out,
        // GrantorAt's last and the moved holder; the meter's lookups of
        // PtdhByGrantee, the GrantAt and GrantorAt gaps, k NarrowAt gaps.
        let pending_reads = 1 + 1 + 1 + 1 + k + 2 + 2 * k + 2 + 3 + k;
        let pending = pending_reads * READ;
        let work = revoke_grant_work(p, k);
        assert!(work >= active.max(pending), "k {k}");
        assert!(work - active.max(pending) < 25_000, "k {k}: its writes' compute only");
    }
    let worst = ru_used(revoke_op_work(p, 16), revoke_state_bytes(16));
    assert_eq!(worst, 4_417_714);
    assert!(worst <= PTDH_MIN_MAX_TX_WORK);
    // Twenty-one revokes at 8 keys would fit the floor and 22 would not;
    // `maxRevokesPerTx` stops at 16 (P65 11).
    let revokes = |n| ru_used(revoke_op_work(p, n), revoke_state_bytes(n));
    assert_eq!((revokes(21), revokes(22)), (5_730_464, 5_993_014));
    assert!(revokes(21) <= PTDH_MIN_MAX_TX_WORK && revokes(22) > PTDH_MIN_MAX_TX_WORK);
    assert_eq!((revoke_grant_work(p, 0), revoke_grant_work(p, 1), revoke_grant_work(p, 8)), (78_900, 101_100, 257_000));
    // At 16 scope items 16 revokes would not fit: the reason for 3.2's
    // bound of 8 on maxScopeItems.
    let at_16 = SESSION_ENVELOPE + REVOKE_COMPUTE + REVOKE_ONCE_READS * READ + 16 * revoke_grant_work(p, 16);
    assert_eq!(ru_used(at_16, revoke_state_bytes(16)), 7_268_914);
}

#[test]
fn ptdh_end_set_admission_covers_its_worst_case() {
    let p = p();
    for k in 0..=SCOPE_ITEMS_CEILING {
        // The grant, AddressBinding, Meta, the LAPSE count, and no scope;
        // the new entry's lookup; the lapse, the release after it, the old
        // entry's skip.
        let worst = WALLET_ENVELOPE
            + END_SET_COMPUTE
            + 4 * READ
            + ABSENT
            + end(k, true).price(p)
            + release(k).price(p)
            + skip().price(p);
        assert_eq!(end_set_op_work(p, k), worst);
    }
    assert_eq!((end_set_op_work(p, 1), end_set_op_work(p, 8)), (189_800, 378_400));
    assert_eq!(ru_used(end_set_op_work(p, 8), END_SET_STATE_BYTES), 547_464);
}

#[test]
fn ptdh_rate_is_rating_set_with_six_reads() {
    let rules = Rules::ptdh_preview([7; 32]);
    let p = rules.prices();
    let rating = crate::ops::RatingSet {
        matter: 1,
        target_kind: 1,
        target: [3; 32],
        category: [4; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    let rate = crate::ops::Op::PtdhRate(crate::ptdh_ops::PtdhRate { rating: rating.clone(), grant_id: [5; 32] });
    let set = crate::ops::Op::RatingSet(rating);
    let work = |op: &crate::ops::Op| super::super::admission_op_work(op, &rules).unwrap();
    // Under the pTDH row RATING_SET counts its two reads and a proxied
    // change's writes; PTDH_RATE its own six and its compute.
    assert_eq!(work(&rate) + RATING_SET_READS * READ + PROXIED_CHANGE_COMPUTE, work(&set) + rate_extra(p));
    assert_eq!(rate_extra(p), 6 * READ + RATE_COMPUTE);
    // RATING_SET's 130,800 for an identity under rule version 6.
    assert_eq!((work(&set), work(&rate)), (140_000, 154_800));
}

/// VOTE_SET's worst with pTDH (P65 11): the waves row's worst at 256 votes,
/// less a released vote's 20,500 for each vote under 256, plus the 54
/// credit reads. 248 fits the floor and 249 does not, for the waves row's
/// figure before and after its membership tests lose a read.
#[test]
fn vote_set_at_248_votes_fits_the_floor() {
    assert_eq!(VOTE_SET_READS, 54);
    for waves_worst in [5_827_864u64, 5_824_164] {
        let at = |v: u64| waves_worst + VOTE_SET_READS * READ - (256 - v) * 20_500;
        let v = u64::from(PTDH_MAX_VOTES_PER_VOTER);
        assert!(at(v) <= PTDH_MIN_MAX_TX_WORK && at(v + 1) > PTDH_MIN_MAX_TX_WORK, "{waves_worst}");
    }
    // The vote scan's check at its most: a TDH voter's 14,100, Principal,
    // 16 wallets and the 54 pTDH reads.
    assert_eq!(14_100 + READ + 16 * READ + vote_check_reads(true, true, 16, true) * READ, 276_800);
    // The waves row's worst SETTLEMENT_REQUEST, with a policy.
    const { assert!(5_865_614 <= PTDH_MIN_MAX_TX_WORK) };
    assert_eq!(vote_check_reads(true, true, 16, true), 54);
    assert_eq!(vote_check_reads(false, false, 0, false), 1);
}

#[test]
fn the_commit_rule_parts() {
    let p = p();
    let (scan, settle) = commit_parts(p, 2_000_000);
    assert_eq!((scan, settle), (596, 595));
    // The rating scan's densest case, a live pTDH grant's reduced rating at
    // 50,000 RU, writes 1 + 40 of 10 records, 410, where rule version 6's
    // wrote 400.
    assert_eq!(rating_scan_part(p, 2_000_000), 410);
    // With the rest of 3.2's rule at the pTDH row and the waves row's vote
    // scan part, 523, the most importRecordsPerBlock is 6,904; the entry's
    // 6,400 keeps about the room the waves row's 7,600 left.
    let rest = 13_861 + 410 + 690 + 2 + 195 + 523;
    assert_eq!(23_776 - rest - scan - settle, 6_904);
    // 5.1's count takes one unit kind a step. A block can mix them: its
    // first unit always runs, and the units after it fill the budget. At
    // most, the first writes the most records of any unit (a check with a
    // 64-key recompute, 66; a release, 45) and the rest write at the
    // densest ratio (a lapse or release at k = 8, 45 for 158,000): 635 and
    // 614 a step. 6,400 still fits beside them.
    let densest = end(8, true);
    let ratio = |first: u64| first + 2_000_000 * densest.writes / densest.price(p);
    let (scan_most, settle_most) = (ratio(check(16, 64).writes), ratio(release(8).writes));
    assert_eq!((scan_most, settle_most), (635, 614));
    assert!(23_776 - rest - (scan_most + 2) - (settle_most + 1) >= 6_400);
}

/// Under the pTDH row, the operations before it count the reads it adds
/// (P65 12): a binding's two and an unbinding's one, against the same
/// operations under the waves row alone.
#[test]
fn binding_and_unbinding_count_the_mask() {
    let (with, without) = (Rules::ptdh_preview([7; 32]), Rules::row7_preview([7; 32]));
    let work = |op: &crate::ops::Op, r: &Rules| super::super::admission_op_work(op, r).unwrap();
    let create = crate::ops::Op::IdentityCreate(crate::ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: String::new(),
        profile_doc_cid: vec![],
    });
    let join = crate::ops::Op::IdentityJoin(crate::ops::IdentityJoin { wallet: [1; 20] });
    let remove = crate::ops::Op::IdentityRemove(crate::ops::IdentityRemove { wallet: [1; 20] });
    assert_eq!(work(&join, &with) - work(&join, &without), BINDING_READS * READ + MASK_WRITE_COMPUTE);
    assert_eq!(work(&remove, &with) - work(&remove, &without), UNBINDING_READS * READ + MASK_WRITE_COMPUTE);
    // The table puts row 8's handle limits before the pTDH row, so under
    // it IDENTITY_CREATE also reads Meta for its anchor's boundCycle
    // (`handles::op_work_extra`), one more read; JOIN and REMOVE don't.
    let meta = crate::handles::op_work_extra(crate::ops::code::IDENTITY_CREATE, READ);
    assert_eq!(meta, READ);
    assert_eq!(work(&create, &with) - work(&create, &without), BINDING_READS * READ + MASK_WRITE_COMPUTE + meta);
    assert_eq!((work(&create, &with), work(&join, &with), work(&remove, &with)), (69_600 + meta, 60_600, 116_900));
}

/// The owner's case's parts, and the fits of the note's table: the most
/// grantees whose admission bound fits the floor and 6,000,000.
#[test]
fn the_fits_table() {
    let p = p();
    let fits = |s: GrantShape, limit: u64| {
        (1..=128u64)
            .filter(|n| {
                let shape = match s.wallets {
                    0 => GrantShape { principals: *n, ..s },
                    _ => GrantShape { wallets: *n, ..s },
                };
                let (op, bytes) = shape.admission(p, PER_BYTE);
                ru_used(op, bytes) <= limit
            })
            .max()
            .unwrap_or(0)
    };
    let owner = GrantShape { principals: 1, items: 1, narrow: 1, decision: true, walks: true, ..GrantShape::default() };
    let wallets = GrantShape { principals: 0, wallets: 1, ..owner };
    let decision = GrantShape { decision_keys: 1, walks: false, ..owner };
    let rep = GrantShape { principals: 1, budget_families: 1, ..GrantShape::default() };
    let wide = GrantShape {
        principals: 0,
        wallets: 1,
        items: 8,
        narrow: 8,
        decision_keys: 7,
        budget_families: 3,
        decision: true,
        walks: true,
        end_day: true,
    };
    let rows = [
        (owner, (52, 54)),
        (wallets, (43, 44)),
        (GrantShape { end_day: true, ..owner }, (20, 20)),
        (GrantShape { end_day: true, ..wallets }, (18, 19)),
        (decision, (61, 62)),
        (GrantShape { items: 0, narrow: 0, ..owner }, (61, 62)),
        (GrantShape { items: 0, narrow: 0, budget_families: 3, ..owner }, (60, 62)),
        (rep, (128, 128)),
        (GrantShape { end_day: true, ..rep }, (56, 57)),
        (wide, (8, 8)),
    ];
    for (s, want) in rows {
        assert_eq!((fits(s, PTDH_MIN_MAX_TX_WORK), fits(s, 6_000_000)), want, "{s:?}");
    }
    // The owner's case at 52 from a grantor at 63 narrow keys, and from a
    // new grantor; a grantee's share.
    let at = |n, new| {
        let s = GrantShape { principals: n, ..owner };
        (s.op_work(p, new), s.state_bytes(new))
    };
    assert_eq!(at(52, false), (2_959_160, 53_512));
    assert_eq!(ru_used(at(52, true).0, at(52, true).1), 5_044_194);
    let (one, two) = (at(1, false), at(2, false));
    assert_eq!((two.0 - one.0) + PER_BYTE * (two.1 - one.1), 90_240);
}

/// VOTE_SET's admission under the pTDH row counts its 54 credit reads,
/// against the waves row's at the same `maxVotesPerVoter`.
#[test]
fn vote_set_counts_the_credit_reads() {
    let with = Rules::ptdh_preview([7; 32]);
    let without = Rules { max_votes_per_voter: with.max_votes_per_voter, ..Rules::row7_preview([7; 32]) };
    let vote = crate::ops::Op::VoteSet(crate::wave_ops::VoteSet::default());
    let work = |r: &Rules| super::super::admission_op_work(&vote, r).unwrap();
    assert_eq!(work(&with) - work(&without), 199_800);
}
