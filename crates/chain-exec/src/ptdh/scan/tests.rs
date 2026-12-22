//! P65's `ptdhCuts`, `ptdhTiming` and `ptdhLentCut` lists for the grant
//! scan, the settle and their bookkeeping, and the cut's bound over
//! randomized grant sets.

use chain_state::keys;
use chain_state::records;
use chain_tx::hash::B32;
use chain_tx::ptdh_ops::scope as flag;

use super::super::book::{self, Ended};
use super::super::holder::{ADDRESS, PRINCIPAL};
use super::super::key::{DECISION, WAVE};
use super::super::list::{LAPSE, SETTLE};
use super::super::narrow;
use super::super::phase::{GRANTORS, LENT_CUTS, NONE};
use super::super::settle;
use super::super::signer::{self, SignerRead};
use super::super::status::{ACTIVE, ENDED, PENDING};
use super::super::testkit::{decision_id, grant_id, identity, prices, scope, wait_ms, wallet, wave_id, work, World};
use super::super::{GROUP_TAIL_NONE, LENT_NEXT_NONE};
use super::*;
use crate::decisions::status as decision_status;
use crate::typed::{Decision, LentCut, LentCutAt, PtdhIn, PtdhReduce, PtdhScan};
use chain_tx::work::ptdh as units;

/// P69's records as a test injects them until the guard drops: defined,
/// g's wallets of `unread` unread, and both queues empty.
fn p69(unread: u16) -> signer::injected::Guard {
    signer::inject(&[(g(), SignerRead { factor: signer::FULL, unread_mask: unread })])
}

const G: u8 = 1;

/// Grantor G with one wallet holding `tdh` on day 8 and `then` on day 9,
/// the row active on day 8, and decisions 1 to 4 in waves 1 to 4.
fn falling(tdh: u64, then: u64) -> World {
    let mut w = World::new();
    w.identity(&identity(G), &[wallet(G)]);
    w.tdh(8, wallet(G), tdh);
    w.tdh(9, wallet(G), then);
    for d in 1..=4 {
        w.decision(d, d);
    }
    w.activate(8);
    w
}

fn g() -> B32 {
    identity(G)
}

/// Every grant made, settled after day 8's vote scan, then day 9 applied.
fn settle_then_fall(w: &mut World) {
    w.settle_after_votes(8);
    w.day(9);
}

fn in_of(w: &World, who: (u8, B32), kind: u8, id: &B32) -> u64 {
    typed::get::<PtdhIn, _>(&w.s, &keys::ptdh_in(who.0, &who.1, kind, id)).unwrap().amount
}

#[test]
fn the_owners_case_cuts_contest_a_and_leaves_b_whole() {
    // P65 section 8: 1,000,000 TDH, 1,000,000 granted in contest A and
    // 200,000 in B, a fall to 900,000: A's grant to 900,000, B's whole.
    let mut w = falling(1_000_000, 900_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 1_000_000, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 200_000, 0);
    settle_then_fall(&mut w);
    let units = w.scan_day();
    assert_eq!((w.amount(&grant_id(1)), w.amount(&grant_id(2))), (900_000, 200_000));
    assert_eq!(units.iter().filter(|u| **u == Unit::Reduced).count(), 1);
    assert_eq!(units.iter().filter(|u| **u == Unit::Cut).count(), 1);
    assert_eq!(units.iter().filter(|u| **u == Unit::Kept).count(), 1);
    // The cut moves out of the grantee's in at once and stays held in the
    // grantor's out until the settle after day 9's vote scan.
    let a = decision_id(1);
    assert_eq!(in_of(&w, World::to(2), DECISION, &a), 900_000);
    let o = w.out(&g(), DECISION, &a);
    assert_eq!((o.amount, o.held, o.reduce_den, o.reduce_day), (900_000, 100_000, 1_000_000, 9));
    assert_eq!(w.out(&g(), DECISION, &decision_id(2)).reduce_day, 0, "B was within T");
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().settle_day, 9);
    // decPeak: ceil(1,000,000 x 900,000 / 1,000,000).
    assert_eq!(w.holder(PRINCIPAL, &g()).dec_peak, 900_000);
    assert!(!records::exists(&w.s, &keys::ptdh_reduce()).unwrap());
    w.settle_after_votes(9);
    let o = w.out(&g(), DECISION, &a);
    assert_eq!((o.amount, o.held), (900_000, 0));
}

#[test]
fn a_grant_takes_the_deepest_ratio_of_its_contests() {
    // P65 section 8: a grant counting in several over contests takes the
    // smallest ratio. Decisions 1 and 2 share wave 1.
    let mut w = falling(1_000, 600);
    w.decision(5, 1);
    w.decision(6, 1);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[5, 6]), 500, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[5]), 500, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[6]), 300, 0);
    settle_then_fall(&mut w);
    w.scan_day();
    // Decision 5: 1,000 over 600, ratio 0.6; decision 6: 800, ratio 0.75.
    assert_eq!([1, 2, 3].map(|n| w.amount(&grant_id(n))), [300, 300, 225]);
    assert_eq!(w.out(&g(), DECISION, &decision_id(5)).amount, 600);
    assert_eq!(w.out(&g(), DECISION, &decision_id(6)).amount, 525);
}

#[test]
fn a_wave_grant_is_cut_by_its_waves_busiest_contest() {
    // A WAVE(w) key's contest is B + Out[WAVE(w)] + its largest DECISION
    // key in w, since its grants count in every decision of w.
    let mut w = falling(1_000, 500);
    w.decision(5, 1);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[1], &[]), 400, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[5]), 100, 0);
    settle_then_fall(&mut w);
    w.scan_day();
    // Decision 1 (1,000) and WAVE(1) (1,000) are over at 0.5; decision 5
    // (500) is within T, so its own grant stays whole.
    assert_eq!([1, 2, 3].map(|n| w.amount(&grant_id(n))), [200, 300, 100]);
    let wave = w.out(&g(), WAVE, &wave_id(1)).amount;
    assert_eq!(wave + w.out(&g(), DECISION, &decision_id(1)).amount, 500);
    assert_eq!(wave + w.out(&g(), DECISION, &decision_id(5)).amount, 300);
}

#[test]
fn an_unlimited_grant_is_cut_by_the_busiest_contest() {
    // UNLIMITED counts in every contest: denDec = outU + outA + decPeak.
    let mut w = falling(1_000, 500);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::UNLIMITED, &[], &[]), 300, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 700, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[2]), 200, 0);
    settle_then_fall(&mut w);
    w.scan_day();
    assert_eq!([1, 2, 3].map(|n| w.amount(&grant_id(n))), [150, 350, 200]);
    let h = w.holder(PRINCIPAL, &g());
    // Decision 1: 150 + 350; decision 2: 150 + 200, within T and uncut.
    assert_eq!((h.out_u, h.out_rep, h.out_nic, h.out_wave_rep), (150, 150, 150, 150));
    assert_eq!(in_of(&w, World::to(3), DECISION, &decision_id(1)), 350);
    assert_eq!(w.holder(PRINCIPAL, &identity(2)).in_u, 150);
}

#[test]
fn consecutive_daily_falls_cut_exactly_with_no_minimum() {
    // Owner, 22 November: "no need for this rule, it should be pro-rata".
    // TDH falls through sales a little each day; each scan cuts exactly,
    // rounding each grant down.
    let mut w = falling(1_000, 999);
    w.tdh(10, wallet(G), 997);
    w.tdh(11, wallet(G), 990);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 400, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(flag::REP, &[], &[]), 1_000, 0);
    settle_then_fall(&mut w);
    let mut seen = vec![];
    for day in 9..=11 {
        w.day(day);
        w.scan_day();
        w.settle_after_votes(day);
        seen.push([1, 2, 3].map(|n| w.amount(&grant_id(n))));
    }
    // Day 9: 600 x 999/1,000 = 599.4 and 400 x 0.999 = 399.6, rounded down.
    assert_eq!(seen, vec![[599, 399, 999], [598, 398, 997], [594, 395, 990]]);
    let o = w.out(&g(), DECISION, &decision_id(1));
    assert_eq!((o.amount, o.held), (989, 0), "every cut settled");
}

#[test]
fn c_and_t_apart_cut_each_family_by_its_own_cap() {
    // P65 section 9: decision-family grants against T, over the wallets
    // P69 reads; budget families against C, over all of them. Wallet 2,
    // at BoundAt index 1, is unread.
    let mut w = World::new();
    w.identity(&g(), &[wallet(1), wallet(2)]);
    w.tdh(8, wallet(1), 1_200);
    w.tdh(8, wallet(2), 800);
    w.tdh(9, wallet(1), 600);
    w.tdh(9, wallet(2), 400);
    w.decision(1, 1);
    w.decision(2, 2);
    w.activate(8);
    let _p69 = p69(0b10);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[]), 1_000, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 1_000, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(flag::REP, &[], &[2]), 1_000, 0);
    w.grant(grant_id(4), &g(), World::to(5), &scope(flag::NIC, &[], &[]), 900, 0);
    settle_then_fall(&mut w);
    w.scan_day();
    // C 1,000, T 600. REP: 2,000 over C, ratio 0.5. NIC: 900 within C.
    // Decision 1: 1,000 over T, ratio 0.6; decision 2 likewise, but grant
    // 3 also counts in REP and takes 0.5.
    assert_eq!([1, 2, 3, 4].map(|n| w.amount(&grant_id(n))), [500, 600, 500, 900]);
    let h = w.holder(PRINCIPAL, &g());
    assert_eq!((h.out_rep, h.out_nic), (1_000, 900));
    assert_eq!(w.ptdh_scan().finished_day, 9);
}

#[test]
fn a_fall_over_several_budget_families_cuts_each_grant_by_its_smallest() {
    let mut w = falling(1_000, 600);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(flag::NIC, &[], &[]), 300, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(flag::REP | flag::NIC, &[], &[]), 400, 0);
    w.grant(grant_id(4), &g(), World::to(5), &scope(flag::WAVE_REP, &[], &[]), 600, 0);
    w.day(9);
    w.scan_day();
    // REP 1,000 at 0.6; NIC 700 at 600/700; wave REP 600, within C.
    assert_eq!([1, 2, 3, 4].map(|n| w.amount(&grant_id(n))), [360, 257, 240, 600]);
    let h = w.holder(PRINCIPAL, &g());
    assert_eq!((h.out_rep, h.out_nic, h.out_wave_rep), (600, 497, 600));
    // A ratings-only grant has no decision side: nothing held, no settle.
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().held, 0);
}

#[test]
fn a_cut_to_zero_ends_the_grant() {
    let mut w = falling(1_000, 0);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(flag::REP, &[], &[]), 400, 0);
    w.settle_after_votes(8);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[2]), 300, 0);
    w.day(9);
    // Walked down from grant 3: the PENDING and the ratings-only grants are
    // deleted, the ACTIVE vote grant ENDED.
    let want = [Unit::Reduced, Unit::CutDeleted, Unit::CutDeleted, Unit::CutEnded];
    assert_eq!(w.scan_day(), want);
    // The ACTIVE vote grant ends with its 600 held; the ratings-only and
    // the PENDING grants leave state at once.
    let ended = w.grant_of(&grant_id(1)).unwrap();
    assert_eq!((ended.status, ended.amount, ended.held, ended.settle_day), (ENDED, 0, 600, 9));
    assert_eq!((w.grant_of(&grant_id(2)), w.grant_of(&grant_id(3))), (None, None));
    assert_eq!(in_of(&w, World::to(2), DECISION, &decision_id(1)), 0);
    assert!(!records::exists(&w.s, &keys::ptdh_in(PRINCIPAL, &identity(2), DECISION, &decision_id(1))).unwrap());
    let h = w.holder(PRINCIPAL, &g());
    assert_eq!((h.grants_out, h.narrow_keys, h.out_rep), (1, 1, 0));
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(1)), None);
    assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &g())).unwrap(), "nothing left");
    assert_eq!(w.ptdh_scan().grantors, 0);
    assert!(!records::exists(&w.s, &keys::ptdh_grantor_at(0)).unwrap());
}

#[test]
fn a_grantor_is_checked_once_per_scan() {
    // Grantors 1, 2 and 3 at PtdhGrantorAt 0, 1 and 2. After grantor 3's
    // check, grantor 1's grants all go; grantor 3 moves into index 0 and the
    // walk meets it again, already checked.
    let mut w = World::new();
    for n in 1..=3 {
        w.identity(&identity(n), &[wallet(n)]);
        w.tdh(8, wallet(n), 100);
        w.tdh(9, wallet(n), 100);
    }
    w.decision(1, 1);
    w.activate(8);
    for n in 1..=3u8 {
        w.grant(grant_id(n.into()), &identity(n), World::to(9), &scope(flag::REP, &[], &[]), 10, 0);
    }
    w.day(9);
    let first = w.scan(1);
    assert_eq!(first.units, vec![Unit::Checked]);
    assert_eq!(book::end(&mut w.s, &grant_id(1), 9), Ok(Ended::Deleted));
    let sc = w.ptdh_scan();
    assert_eq!((sc.grantors, sc.next), (2, 2), "the cursor stays on the list");
    let rest = w.scan(2_000_000);
    assert_eq!(rest.units, vec![Unit::Checked, Unit::GrantorSkipped]);
    assert_eq!(w.ptdh_scan().finished_day, 9);
}

#[test]
fn deletions_during_a_reduction_keep_the_walk_exact() {
    // P65 section 4: revokes stay open during a cut. The walk skips ENDED
    // grants and those cut that day, its cursor clamped after a deletion.
    // Grant 0 is REP-only, at index 0; grants 1 to 4 total 1,000 in
    // decision 1, against T falling to 500.
    let mut w = falling(1_000, 500);
    w.grant(grant_id(0), &g(), World::to(2), &scope(flag::REP, &[], &[]), 100, 0);
    for n in 1..5 {
        w.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 250, 0);
    }
    settle_then_fall(&mut w);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    assert_eq!(w.scan(1).units, vec![Unit::Cut], "grant 4, at index 4");
    // Revoking grant 0 deletes it at once: grant 4, already cut, moves into
    // index 0 and the cursor is clamped to the list. Revoking grant 2 ends
    // it with its amount held, in place.
    assert_eq!(book::end(&mut w.s, &grant_id(0), 9), Ok(Ended::Deleted));
    let red = typed::get::<PtdhReduce, _>(&w.s, &keys::ptdh_reduce()).unwrap();
    assert_eq!((red.next, w.grant_of(&grant_id(4)).unwrap().list_index), (4, 0));
    assert_eq!(book::end(&mut w.s, &grant_id(2), 9), Ok(Ended::Held));
    let rest: Vec<Unit> = (0..10).flat_map(|_| w.scan(1).units).collect();
    assert_eq!(rest, vec![Unit::Cut, Unit::WalkSkipped, Unit::Cut, Unit::WalkSkipped]);
    // Grants 1, 3 and 4 cut once each at 0.5; grant 2 ended whole.
    assert_eq!([1, 2, 3, 4].map(|n| w.amount(&grant_id(n))), [125, 0, 125, 125]);
    assert_eq!(w.out(&g(), DECISION, &decision_id(1)).amount, 375);
    assert_eq!(w.ptdh_scan().finished_day, 9);
}

#[test]
fn the_recompute_stores_the_exact_peak_with_dead_keys_at_0() {
    // decPeak is an upper bound; over T by it alone, the recompute finds
    // the exact value, decision 1 ENDED counting 0, and nothing is cut.
    let mut w = falling(1_000, 400);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 300, 0);
    let mut d1 = typed::get::<Decision, _>(&w.s, &keys::decision(&decision_id(1))).unwrap();
    d1.status = decision_status::ENDED;
    typed::put(&mut w.s, &keys::decision(&decision_id(1)), &d1).unwrap();
    assert_eq!(w.holder(PRINCIPAL, &g()).dec_peak, 600);
    w.day(9);
    let one = w.scan(2_000_000);
    assert_eq!(one.units, vec![Unit::Recomputed], "over by decPeak alone, within once recomputed");
    let check = work().cursor() + work().check(1, 2);
    assert_eq!(one.used, check, "the recompute's two entries, no over contest");
    assert_eq!(w.holder(PRINCIPAL, &g()).dec_peak, 300);
    assert_eq!((w.amount(&grant_id(1)), w.amount(&grant_id(2))), (600, 300));
}

fn settle_day_of(w: &World, id: u32) -> u32 {
    w.grant_of(&grant_id(id)).unwrap().settle_day
}

#[test]
fn the_d_rule_on_each_side_of_the_vote_scans_start() {
    // P65 section 3: D = M until a vote scan of a day at or after M has
    // started, then M + 1.
    let mut w = falling(1_000, 1_000);
    w.votes(7, None);
    assert_eq!(book::settle_day(&w.s, 8), Ok(8), "day 8's scan has not started");
    w.votes(7, Some(8));
    assert_eq!(book::settle_day(&w.s, 8), Ok(9), "under way");
    w.votes(8, None);
    assert_eq!(book::settle_day(&w.s, 8), Ok(9), "finished");
    w.votes(7, Some(7));
    assert_eq!(book::settle_day(&w.s, 8), Ok(8), "an earlier day's scan");
    // So a grant made before the day's scan starts settles after it.
    w.votes(7, None);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 100, 0);
    w.votes(7, Some(8));
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 100, 0);
    assert_eq!((settle_day_of(&w, 1), settle_day_of(&w, 2)), (8, 9));
    // Nothing settles before day 8's scan finishes.
    assert_eq!(w.settle(2_000_000).units, vec![]);
    w.settle_after_votes(8);
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ACTIVE);
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().status, PENDING);
    assert_eq!(in_of(&w, World::to(2), DECISION, &decision_id(1)), 100);
    assert_eq!(in_of(&w, World::to(3), DECISION, &decision_id(1)), 0);
    w.settle_after_votes(9);
    assert_eq!(in_of(&w, World::to(3), DECISION, &decision_id(1)), 100);
}

#[test]
fn a_revoke_holds_the_weight_until_the_settle() {
    // P65 section 7: the grantee's in leaves at once; the grantor's out is
    // held until the settle after the next vote scan, so the same TDH
    // can't be granted again before it.
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 700, 0);
    w.settle_after_votes(8);
    assert_eq!(book::end(&mut w.s, &grant_id(1), 8), Ok(Ended::Held));
    assert_eq!(in_of(&w, World::to(2), DECISION, &decision_id(1)), 0);
    let o = w.out(&g(), DECISION, &decision_id(1));
    assert_eq!((o.amount, o.held, o.grants), (0, 700, 0));
    assert_eq!(settle_day_of(&w, 1), 9, "day 8's scan has finished");
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(1)), None);
    assert!(!records::exists(&w.s, &keys::ptdh_out(&g(), DECISION, &decision_id(1))).unwrap());
    assert_eq!(w.holder(PRINCIPAL, &g()).narrow_keys, 0);
}

#[test]
fn a_lapse_ends_a_grant_when_the_scan_of_its_day_reaches_it() {
    let mut w = falling(1_000, 1_000);
    w.tdh(10, wallet(G), 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 100, 10);
    w.grant(grant_id(2), &g(), World::to(3), &scope(flag::NIC, &[], &[]), 100, 10);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[2]), 100, 9);
    w.settle_after_votes(8);
    // PTDH_END_SET moves grant 3's day to 10: its day-9 entry is skipped.
    let mut g3 = w.grant_of(&grant_id(3)).unwrap();
    g3.end_day = 10;
    typed::put(&mut w.s, &keys::ptdh_grant(&grant_id(3)), &g3).unwrap();
    book::append(&mut w.s, LAPSE, 10, &grant_id(3)).unwrap();
    w.day(9);
    assert_eq!(w.scan_day(), vec![Unit::LapseSkipped, Unit::Checked]);
    assert!(!records::exists(&w.s, &keys::ptdh_list_count(LAPSE, 9)).unwrap());
    w.settle_after_votes(9);
    w.day(10);
    let units = w.scan_day();
    assert_eq!(units.iter().filter(|u| **u == Unit::Lapsed).count(), 3);
    let g1 = w.grant_of(&grant_id(1)).unwrap();
    assert_eq!((g1.status, g1.held, g1.settle_day), (ENDED, 100, 10));
    assert_eq!(w.grant_of(&grant_id(2)), None, "ratings-only: gone at once");
    assert_eq!(w.ptdh_scan().lapse_day, 10);
    w.settle_after_votes(10);
    assert_eq!((w.grant_of(&grant_id(1)), w.grant_of(&grant_id(3))), (None, None));
}

#[test]
fn activation_writes_the_scans_values() {
    let mut w = World::new();
    w.activate(12);
    let sc = w.ptdh_scan();
    let want = PtdhScan {
        start_ms: 0,
        lent_next: LENT_NEXT_NONE,
        group_tail: crate::ptdh::GROUP_TAIL_NONE,
        finished_day: 12,
        lapse_day: 12,
        settle_cursor: 12,
        ..PtdhScan::default()
    };
    assert_eq!(sc, want);
    // Day 12's scan is done: the next starts on day 13.
    assert_eq!(w.scan(2_000_000), Scanned::default());
    w.day(13);
    w.now_ms = 77;
    let started = w.scan(0);
    assert_eq!(started, Scanned::default(), "no grantor: start, lapses, phases and done are free");
    assert_eq!((w.ptdh_scan().finished_day, w.ptdh_scan().start_ms), (13, 77));
}

#[test]
fn the_vote_scan_waits_for_the_grant_scan_up_to_the_bound() {
    // P65 section 8: the vote scan of N starts once the grant scan of N has
    // finished, or has run grantScanWaitMs; an earlier day's scan still
    // running at N counts, so the wait never spans days.
    let wait = 7_200_000;
    let run = |phase, start_ms, finished_day| PtdhScan { phase, start_ms, finished_day, ..PtdhScan::default() };
    assert!(grants_allow_votes(&run(NONE, 0, 9), 0, 9, wait), "finished");
    assert!(!grants_allow_votes(&run(NONE, 0, 8), 0, 9, wait), "not started");
    assert!(!grants_allow_votes(&run(GRANTORS, 1_000, 8), 1_000 + wait - 1, 9, wait));
    assert!(grants_allow_votes(&run(GRANTORS, 1_000, 8), 1_000 + wait, 9, wait), "the bound");
    assert!(grants_allow_votes(&run(LENT_CUTS, 1_000, 7), 1_000 + wait, 9, wait), "day 8's scan, still running");
    assert!(grants_allow_votes(&run(LAPSES, 5, 8), 5, 9, 0), "a bound of 0");
}

#[test]
fn a_cut_after_the_vote_scan_started_settles_after_the_next_scan() {
    // Past the bound the vote scan of day 9 runs while the grant scan is
    // still cutting: the late cut takes D = 10, so its weight stays held
    // through day 9's settle and returns after day 10's vote scan.
    let mut w = falling(1_000, 500);
    for n in 0..3 {
        w.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 300, 0);
    }
    settle_then_fall(&mut w);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    assert_eq!(w.scan(1).units, vec![Unit::Cut]);
    // The bound passes: day 9's vote scan starts.
    w.votes(8, Some(9));
    w.scan_day();
    let early = w.grant_of(&grant_id(2)).unwrap();
    let late = w.grant_of(&grant_id(0)).unwrap();
    assert_eq!((early.settle_day, late.settle_day), (9, 10));
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().held, 0);
    assert_eq!(w.grant_of(&grant_id(0)).unwrap().held, 134, "300 - trunc(300 x 500 / 900)");
    w.settle_after_votes(10);
    assert_eq!(w.out(&g(), DECISION, &decision_id(1)).held, 0);
}

#[test]
fn the_first_unit_always_runs_and_free_steps_need_3000() {
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[]), 10, 0);
    w.day(9);
    // A budget of 1: the start and the move to phase 2 are free, then the
    // check runs alone, at the prices lane's check of one wallet and no
    // recompute, with the block's cursor reads.
    let one = w.scan(1);
    let check = work().cursor() + work().check(1, 0);
    assert_eq!((one.used, one.units), (check, vec![Unit::Checked]));
    assert_eq!(w.ptdh_scan().phase, GRANTORS, "the free move on waits for room");
    let next = w.scan(0);
    assert_eq!((next.used, w.ptdh_scan().finished_day), (0, 9));
    // The settle's day moves are free, and its first unit always runs.
    let mut v = falling(1_000, 1_000);
    for n in 0..3 {
        v.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 10, 0);
    }
    v.votes(8, None);
    let first = v.settle(1);
    assert_eq!(first.units, vec![settle::Unit::Activated]);
    assert_eq!(v.ptdh_scan().settle_next, 2);
}

/// Grantors 1 and 2, each with a REP grant within its caps, on days 8 to 10.
fn two_grantors() -> World {
    let mut w = World::new();
    for n in 1..=2 {
        w.identity(&identity(n), &[wallet(n)]);
        for day in 8..=10 {
            w.tdh(day, wallet(n), 100);
        }
    }
    w.activate(8);
    for n in 1..=2u8 {
        w.grant(grant_id(n.into()), &identity(n), World::to(9), &scope(flag::REP, &[], &[]), 10, 0);
    }
    w
}

#[test]
fn a_scan_due_when_one_finishes_starts_in_the_same_block() {
    // P65 section 3: starting a scan is a free step. Day 9's scan, a day
    // behind once day 10 is applied, finishes and day 10's starts and runs
    // in the same block, its startMs that block's time.
    let mut w = two_grantors();
    w.day(9);
    assert_eq!(w.scan(1).units, vec![Unit::Checked]);
    w.day(10);
    w.now_ms = 5_000;
    assert_eq!(w.scan(2_000_000).units, vec![Unit::Checked, Unit::Checked, Unit::Checked]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.finished_day, sc.scan_day, sc.start_ms), (NONE, 10, 10, 5_000));
}

#[test]
fn one_check_of_p69s_queues_a_block_even_across_two_scans() {
    // P65 section 3: each check of P69's queues is one unit, at most one a
    // block, passing or not. Day 9's scan passes its check and finishes;
    // day 10's starts in the same block and stops before its own check,
    // which the next block makes.
    let mut w = two_grantors();
    let _p69 = p69(0);
    w.day(9);
    assert_eq!(w.scan(1).units, vec![Unit::Checked]);
    w.day(10);
    assert_eq!(w.scan(2_000_000).units, vec![Unit::Checked, PASS, Unit::Checked, Unit::Checked]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.scan_day, sc.phase, sc.next), (10, GRANTORS, 0));
    assert_eq!(w.scan(2_000_000).units, vec![PASS]);
    assert_eq!((w.ptdh_scan().phase, w.ptdh_scan().finished_day), (NONE, 10));
}

#[test]
fn a_capped_step_stops_before_a_unit_and_runs_the_free_steps_before_it() {
    // The vectors' maxUnits: the cap stops the step before its next unit,
    // after the free steps that lead to it, as the reference's model does.
    let mut w = two_grantors();
    w.day(9);
    let cx = Cx { now_ms: 0, inputs: &w.held, work: work(), p69: false, wait_ms: wait_ms() };
    let one = step_capped(&mut w.s, &cx, u64::MAX, 1).unwrap();
    assert_eq!(one.units, vec![Unit::Checked]);
    assert_eq!(w.ptdh_scan().next, 1, "the second grantor is still to check");
    let cx = Cx { now_ms: 0, inputs: &w.held, work: work(), p69: false, wait_ms: wait_ms() };
    let rest = step_capped(&mut w.s, &cx, u64::MAX, 1).unwrap();
    assert_eq!(rest.units, vec![Unit::Checked]);
    // No unit is left: the free moves to phase 3 and the finish still run.
    assert_eq!((w.ptdh_scan().phase, w.ptdh_scan().finished_day), (NONE, 9));
}

// ---- Phase 3: the lent-vote cut (P69 5.8, item 4) ----

/// G's grants for the lent-cut tests, settled: 1 vote-only, 2 mixed (REP
/// and decision 2), 3 REP-only, and 4 vote-only made after the settle,
/// still PENDING.
fn lent_world() -> World {
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 100, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(flag::REP, &[], &[2]), 200, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(flag::REP, &[], &[]), 300, 0);
    w.settle_after_votes(8);
    w.grant(grant_id(4), &g(), World::to(5), &scope(0, &[], &[3]), 50, 0);
    w.day(9);
    w
}

/// The check of P69's queues that finds both clear at the handover, as
/// `p69(0)` leaves them.
const PASS: Unit = Unit::Look(Look::HandoverPass);

fn queue(w: &mut World, entries: &[B32]) {
    for (i, p) in entries.iter().enumerate() {
        let i = u32::try_from(i).unwrap();
        typed::put(&mut w.s, &keys::lent_cut_at(i), &LentCutAt { p: *p, day: 9 }).unwrap();
    }
    let tail = u32::try_from(entries.len()).unwrap();
    typed::put(&mut w.s, &keys::lent_cut(), &LentCut { head: 0, tail }).unwrap();
}

#[test]
fn a_majority_change_ends_lent_vote_weight_and_keeps_budgets() {
    let mut w = lent_world();
    queue(&mut w, &[g()]);
    let _p69 = p69(0);
    let units = w.scan_day();
    let tail: Vec<Unit> = units.iter().copied().skip_while(|u| *u != PASS).collect();
    // Grants walked down from index 3: 4 (PENDING), 3 (REP-only), 2, 1.
    let want = [PASS, Unit::Taken, Unit::LentEnded, Unit::LentSkipped, Unit::LentVotesEnded, Unit::LentEnded];
    assert_eq!(tail[..6], want[..]);
    assert_eq!(tail[6], Unit::LentDone);
    // The vote-only ACTIVE grant ends with its amount held; the PENDING one
    // leaves at once.
    let g1 = w.grant_of(&grant_id(1)).unwrap();
    assert_eq!((g1.status, g1.held), (ENDED, 100));
    assert_eq!(w.grant_of(&grant_id(4)), None);
    // The mixed grant keeps its REP side: ACTIVE, amount 200, votesEnded.
    let g2 = w.grant_of(&grant_id(2)).unwrap();
    assert_eq!((g2.status, g2.amount, g2.held, g2.votes_ended, g2.settle_day), (ACTIVE, 200, 200, 1, 9));
    // Its In leaves with its In.grants (the record goes), and Out.grants
    // falls by 1 while its held stays (P65 section 8, phase 3).
    let in_key = keys::ptdh_in(PRINCIPAL, &identity(3), DECISION, &decision_id(2));
    assert!(!records::exists(&w.s, &in_key).unwrap());
    let o = w.out(&g(), DECISION, &decision_id(2));
    assert_eq!((o.amount, o.held, o.grants), (0, 200, 0));
    assert_eq!(w.holder(PRINCIPAL, &g()).out_rep, 500, "REP grants keep their budget");
    let lc = typed::get::<LentCut, _>(&w.s, &keys::lent_cut()).unwrap();
    assert_eq!((lc.head, lc.tail, w.ptdh_scan().lent_next), (1, 1, LENT_NEXT_NONE));
    assert!(!records::exists(&w.s, &keys::lent_cut_at(0)).unwrap());
    // The settle returns the weight; the mixed grant still rates.
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(1)), None);
    let g2 = w.grant_of(&grant_id(2)).unwrap();
    assert_eq!((g2.status, g2.amount, g2.held), (ACTIVE, 200, 0));
    assert!(!records::exists(&w.s, &keys::ptdh_out(&g(), DECISION, &decision_id(2))).unwrap());
    // Its grantee still gives REP as g through it (PTDH_RATE).
    w.identity(&identity(3), &[wallet(3)]);
    w.identity(&identity(5), &[wallet(5)]);
    let cat = [0xca; 32];
    let art = crate::typed::Category { name: "Art".into(), created_height: 1 };
    typed::put(&mut w.s, &keys::category(&cat), &art).unwrap();
    assert_eq!(rate_as(&mut w, identity(3), wallet(3), &grant_id(2), &identity(5), &cat, 10), Ok(()));
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().used_rep, 10);
}

/// PTDH_RATE of `value` REP in category `cat` on `target`, through grant
/// `grant`, signed by identity p's wallet `a`.
fn rate_as(
    w: &mut World,
    p: B32,
    a: [u8; 20],
    grant: &B32,
    target: &B32,
    cat: &B32,
    value: i64,
) -> Result<(), crate::error::Fail> {
    use chain_tx::ops::{RatingSet, TARGET_PRINCIPAL};
    let (h, signer) = crate::ptdh::fixture::signed_by(p, a);
    let params = crate::ptdh::fixture::ptdh_params();
    let m = crate::meter::Meter::unlimited();
    let ordinal = crate::EntryOrdinal::new();
    let c = crate::handlers::Cx {
        tdh: &w.held,
        meter: &m,
        entry_ordinal: &ordinal,
        ..crate::handlers::testkit::cx(&h, &signer, &params)
    };
    let rating = RatingSet {
        matter: 1,
        target_kind: TARGET_PRINCIPAL,
        target: *target,
        category: *cat,
        category_name: String::new(),
        value,
        prior_version: 0,
    };
    crate::ptdh::rate::rate(&mut w.s, &c, &chain_tx::ptdh_ops::PtdhRate { rating, grant_id: *grant })
}

#[test]
fn a_pending_mixed_grant_becomes_active_at_its_settle_with_no_in() {
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::NIC, &[], &[1]), 100, 0);
    w.day(9);
    queue(&mut w, &[g()]);
    let _p69 = p69(0);
    w.scan_day();
    let g1 = w.grant_of(&grant_id(1)).unwrap();
    assert_eq!((g1.status, g1.votes_ended, g1.held, g1.settle_day), (PENDING, 1, 0, 8));
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ACTIVE);
    assert!(!records::exists(&w.s, &keys::ptdh_in(PRINCIPAL, &identity(2), DECISION, &decision_id(1))).unwrap());
    assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &identity(2))).unwrap());
}

#[test]
fn a_revoke_during_the_lent_walk_clamps_its_cursor() {
    let mut w = lent_world();
    queue(&mut w, &[g()]);
    let _p69 = p69(0);
    while w.ptdh_scan().lent_next == LENT_NEXT_NONE {
        w.scan(1);
    }
    assert_eq!(w.ptdh_scan().lent_next, 4);
    // Grant 3 (REP-only, index 2) is revoked and leaves at once: grant 4
    // moves into index 2, and the cursor comes down to the list's 3.
    assert_eq!(book::end(&mut w.s, &grant_id(3), 9), Ok(Ended::Deleted));
    assert_eq!(w.ptdh_scan().lent_next, 3);
    assert_eq!(w.grant_of(&grant_id(4)).unwrap().list_index, 2);
    let rest = w.scan_day();
    assert_eq!(rest[..4], [Unit::LentEnded, Unit::LentVotesEnded, Unit::LentEnded, Unit::LentDone][..]);
    assert_eq!(w.grant_of(&grant_id(4)), None);
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().votes_ended, 1);
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ENDED);
    w.settle_after_votes(9);
    assert_eq!(w.grant_of(&grant_id(1)), None);
    assert!(!records::exists(&w.s, &keys::ptdh_out(&g(), DECISION, &decision_id(1))).unwrap());
}

#[test]
fn an_entry_whose_identity_is_gone_or_holds_nothing_is_dropped() {
    let mut w = lent_world();
    // Identity 40 does not exist; identity 41 exists and holds no pTDH.
    let (gone, idle) = (identity(40), identity(41));
    w.identity(&idle, &[wallet(41)]);
    queue(&mut w, &[gone, idle, g()]);
    let _p69 = p69(0);
    let units = w.scan_day();
    let lent: Vec<Unit> = units.iter().copied().skip_while(|u| *u != PASS).skip(1).take(3).collect();
    assert_eq!(lent, vec![Unit::Dropped, Unit::Dropped, Unit::Taken]);
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ENDED);
    let lc = typed::get::<LentCut, _>(&w.s, &keys::lent_cut()).unwrap();
    assert_eq!((lc.head, lc.tail), (3, 3));
}

#[test]
fn two_entries_in_a_row_reset_the_sentinel_between_them() {
    let mut w = lent_world();
    let h = identity(7);
    w.identity(&h, &[wallet(7)]);
    w.tdh(8, wallet(7), 500);
    w.tdh(9, wallet(7), 500);
    w.grant(grant_id(20), &h, World::to(2), &scope(0, &[], &[1]), 50, 0);
    queue(&mut w, &[g(), h]);
    let _p69 = p69(0);
    let mut sentinels = 0;
    for _ in 0..200 {
        let before = w.ptdh_scan().lent_next;
        let units = w.scan(1).units;
        if units == vec![Unit::LentDone] {
            assert_eq!((before, w.ptdh_scan().lent_next), (0, LENT_NEXT_NONE));
            sentinels += 1;
        }
        if w.ptdh_scan().finished_day == 9 {
            break;
        }
    }
    assert_eq!(sentinels, 2);
    assert_eq!(w.grant_of(&grant_id(20)), None, "identity 7's PENDING vote grant");
}

#[test]
fn a_votes_ended_grant_with_held_settles_after_a_revoke_a_lapse_or_a_cut() {
    // Each way a votesEnded grant with held can end returns its budget
    // side at once and leaves it ENDED until its settle deletes it.
    for way in 0..3 {
        let mut w = falling(1_000, 1_000);
        let end_day = if way == 1 { 10 } else { 0 };
        w.tdh(10, wallet(G), if way == 2 { 0 } else { 1_000 });
        w.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[1]), 200, end_day);
        w.settle_after_votes(8);
        w.day(9);
        queue(&mut w, &[g()]);
        let _p69 = p69(0);
        w.scan_day();
        assert_eq!(w.grant_of(&grant_id(1)).unwrap().votes_ended, 1);
        match way {
            0 => assert_eq!(book::end(&mut w.s, &grant_id(1), 9), Ok(Ended::Held)),
            _ => {
                w.day(10);
                w.scan_day();
            }
        }
        let g1 = w.grant_of(&grant_id(1)).unwrap();
        assert_eq!((g1.status, g1.amount, g1.held), (ENDED, 0, 200), "way {way}");
        assert_eq!(w.holder(PRINCIPAL, &g()).out_rep, 0, "way {way}");
        w.settle_after_votes(10);
        assert_eq!(w.grant_of(&grant_id(1)), None, "way {way}");
        assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &g())).unwrap(), "way {way}");
    }
}

#[test]
fn phase_3_waits_for_p69s_queues_and_the_bound_applies_meanwhile() {
    let mut w = lent_world();
    queue(&mut w, &[g()]);
    let guard = p69(0);
    // Stage 1: the day queue's head is day 9, the scan's day.
    signer::injected::set_queues(&guard, Some(9), 0, 0);
    w.now_ms = 1_000;
    let first = w.scan(2_000_000);
    assert_eq!(first.units.last(), Some(&Unit::Look(Look::DayQueueWait)));
    // One look a block: the next block looks again, once, and waits, at
    // the prices lane's queue check.
    let again = w.scan(2_000_000);
    let look = work().cursor() + work().queue_check();
    assert_eq!((again.used, again.units), (look, vec![Unit::Look(Look::DayQueueWait)]));
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.finished_day, sc.group_tail), (GRANTORS, 8, GROUP_TAIL_NONE));
    // While it waits, the vote scan of day 9 may start once the bound has
    // passed.
    assert!(!grants_allow_votes(&sc, 1_000 + 7_199_999, 9, 7_200_000));
    assert!(grants_allow_votes(&sc, 1_000 + 7_200_000, 9, 7_200_000));
    // Only day 10 left in the day queue, the group queue empty: the look
    // passes at the handover, charged as a look, and phase 3 starts.
    signer::injected::set_queues(&guard, Some(10), 4, 4);
    let cleared = w.scan(work().queue_check());
    assert_eq!((cleared.used, cleared.units), (look, vec![PASS]), "a look that passes costs the same");
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.group_tail), (LENT_CUTS, GROUP_TAIL_NONE));
    w.scan_day();
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ENDED);
}

#[test]
fn phase_3_waits_for_the_group_tail_recorded_once_the_day_queue_is_clear() {
    // P65 section 8, phase 3: the day step queues day N's group entries
    // only once it has taken day N, so the tail is recorded when the day
    // queue is clear; entries queued after it never hold phase 3 back.
    let mut w = lent_world();
    queue(&mut w, &[g()]);
    let guard = p69(0);
    let look = |w: &mut World| w.scan(1).units;
    // The grantor's check, then a look: the day queue still holds day 9,
    // so no tail yet.
    signer::injected::set_queues(&guard, Some(9), 0, 0);
    assert_eq!(look(&mut w), vec![Unit::Checked]);
    assert_eq!(look(&mut w), vec![Unit::Look(Look::DayQueueWait)]);
    assert_eq!(w.ptdh_scan().group_tail, GROUP_TAIL_NONE);
    // The day step has taken day 9 and queued three group entries: the
    // look records tail 3 and waits.
    signer::injected::set_queues(&guard, None, 0, 3);
    let handover = w.scan(1);
    let price = work().cursor() + work().queue_check();
    assert_eq!((handover.used, handover.units), (price, vec![Unit::Look(Look::HandoverWait)]));
    assert_eq!(w.ptdh_scan().group_tail, 3);
    // Stage 2 reads only the group queue: a new day 9 entry in the day
    // queue no longer counts, nor do group entries queued after the tail.
    signer::injected::set_queues(&guard, Some(9), 2, 7);
    let two = w.scan(1);
    assert_eq!((two.used, two.units), (price, vec![Unit::Look(Look::GroupQueueWait)]));
    assert_eq!(w.ptdh_scan().group_tail, 3, "the tail stays");
    signer::injected::set_queues(&guard, Some(9), 3, 7);
    assert_eq!(look(&mut w), vec![Unit::Look(Look::GroupQueuePass)]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.group_tail), (LENT_CUTS, GROUP_TAIL_NONE), "the tail goes once phase 3 starts");
}

#[test]
fn the_group_queues_wait_ends_at_grant_scan_wait_ms_and_the_day_queues_does_not() {
    // P65 section 8, phase 3: at the handover and in stage 2 the check
    // passes once the block's time is startMs + grantScanWaitMs, with group
    // entries still untaken; stage 1, the day queue's wait, has no bound.
    let start = 1_000;
    let bound = start + wait_ms();
    // A scan started at `start` whose phase 2 has checked g, at its end.
    let started = || {
        let mut w = lent_world();
        queue(&mut w, &[g()]);
        w.now_ms = start;
        assert_eq!(w.scan(1).units, vec![Unit::Checked]);
        let sc = w.ptdh_scan();
        assert_eq!((sc.start_ms, sc.phase, sc.next), (start, GRANTORS, 0));
        w
    };
    let guard = p69(0);
    // Stage 1 at and past the bound: the day queue still holds day 9.
    signer::injected::set_queues(&guard, Some(9), 0, 0);
    let mut w = started();
    for now in [bound, start + 3 * wait_ms()] {
        w.now_ms = now;
        assert_eq!(w.scan(1).units, vec![Unit::Look(Look::DayQueueWait)], "no bound on the day queue at {now}");
    }
    // The day queue clear and three group entries queued: the handover 1 ms
    // before the bound records the tail and waits.
    signer::injected::set_queues(&guard, None, 0, 3);
    let mut w = started();
    w.now_ms = bound - 1;
    assert_eq!(w.scan(1).units, vec![Unit::Look(Look::HandoverWait)]);
    assert_eq!(w.ptdh_scan().group_tail, 3);
    // Stage 2 still waits 1 ms before the bound. At the bound it passes with
    // group entries 0 to 2 untaken, and phase 3 takes g's lent-cut entry.
    assert_eq!(w.scan(1).units, vec![Unit::Look(Look::GroupQueueWait)]);
    w.now_ms = bound;
    assert_eq!(w.scan(1).units, vec![Unit::Look(Look::GroupQueuePass)]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.group_tail), (LENT_CUTS, GROUP_TAIL_NONE));
    assert_eq!(w.scan(1).units, vec![Unit::Taken]);
    // A handover already at the bound passes at once.
    let mut w = started();
    w.now_ms = bound;
    assert_eq!(w.scan(1).units, vec![Unit::Look(Look::HandoverPass)]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.group_tail), (LENT_CUTS, GROUP_TAIL_NONE));
}

#[test]
fn the_group_queues_wait_is_the_block_rule_sets_grant_scan_wait_ms() {
    // `Cx::of` takes grantScanWaitMs from the block's rule set (0x0686), so
    // a rule set of 5 s ends the group queue's wait 5 s after the scan
    // started, not the row's 2 hours: the handover waits 1 ms before that
    // and passes at it.
    use crate::params::{Block, Params};
    use chain_tx::rules::Rules;
    let wait = 5_000;
    assert_ne!(wait, wait_ms());
    let params = Params::new(Rules { grant_scan_wait_ms: wait, ..Rules::ptdh_preview([0; 32]) });
    let ordinal = crate::EntryOrdinal::new();
    let guard = p69(0);
    // The day queue clear, three group entries untaken.
    signer::injected::set_queues(&guard, None, 0, 3);
    for (at, look) in [(1_000 + wait - 1, Look::HandoverWait), (1_000 + wait, Look::HandoverPass)] {
        // A scan started at 1,000 ms whose phase 2 has checked g.
        let mut w = lent_world();
        queue(&mut w, &[g()]);
        w.now_ms = 1_000;
        assert_eq!(w.scan(1).units, vec![Unit::Checked]);
        let env =
            Env { block: Block { height: 5, time_ms: at }, params: &params, tdh: &w.held, entry_ordinal: &ordinal };
        assert_eq!(Cx::of(&env).wait_ms, wait);
        assert_eq!(run(&mut w.s, &env, 1).unwrap().units, vec![Unit::Look(look)], "at {at} ms");
    }
}

#[test]
fn without_p69_phase_3_reads_nothing_and_ends_at_once() {
    // P65 section 1: under a rule set that doesn't define P69's records the
    // lent-cut queue is empty. An entry left in state is never read.
    let mut w = lent_world();
    typed::put(&mut w.s, &keys::lent_cut(), &LentCut { head: 0, tail: 5 }).unwrap();
    let units = w.scan_day();
    assert!(!units.iter().any(|u| matches!(u, Unit::Look(_) | Unit::Taken)));
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().status, ACTIVE);
    assert_eq!(w.ptdh_scan().phase, NONE);
}

// ---- Wallet grantees and the receiving mask ----

#[test]
fn a_bound_wallet_grantees_in_sets_and_clears_its_identitys_mask_bit() {
    let mut w = falling(1_000, 1_000);
    let p = identity(30);
    w.identity(&p, &[wallet(30), wallet(31)]);
    let to = World::to_wallet(wallet(31));
    w.grant(grant_id(1), &g(), to, &scope(0, &[], &[1]), 100, 0);
    w.settle_after_votes(8);
    assert_eq!(w.holder(ADDRESS, &to.1).in_keys, 1);
    assert_eq!(w.holder(PRINCIPAL, &p).receiving_mask, 0b10, "BoundAt index 1");
    book::end(&mut w.s, &grant_id(1), 9).unwrap();
    assert_eq!(w.holder(PRINCIPAL, &p).receiving_mask, 0);
    assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &p)).unwrap());
    assert!(!records::exists(&w.s, &keys::ptdh_holder(ADDRESS, &to.1)).unwrap());
}

// ---- The cut's bound over randomized grant sets ----

/// What a grant covers, as the randomized test made it.
struct Cover {
    grantee: B32,
    rep: bool,
    nic: bool,
    wave_rep: bool,
    unlimited: bool,
    all: bool,
    waves: Vec<B32>,
    decisions: Vec<B32>,
}

impl Cover {
    fn every(&self) -> bool {
        self.unlimited || self.all
    }

    /// Whether it counts in decision `d` of wave `w`.
    fn counts_in(&self, d: &B32, w: &B32) -> bool {
        self.every() || self.waves.contains(w) || self.decisions.contains(d)
    }
}

#[test]
fn every_over_contest_ends_within_t_and_every_budget_within_c() {
    // P65 section 8, "What a cut achieves", over many grant sets of up to
    // 64 narrow keys, half of them with C and T apart: after the scan,
    // every contest (each decision, and B alone) totals at most T, every
    // budget family at most C, and a grant that no over contest or family
    // reaches is untouched. The grantor's out, the held amounts and every
    // grantee's in stay the sums of the grants.
    let mut seed: u64 = 0x6529_0065;
    let mut next = |m: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % m
    };
    for round in 0..80 {
        let mut w = World::new();
        // Half the rounds, a second wallet that P69 doesn't read: C counts
        // it, T doesn't.
        let apart = round % 2 == 1;
        let wallets: Vec<[u8; 20]> = if apart { vec![wallet(G), wallet(40)] } else { vec![wallet(G)] };
        w.identity(&g(), &wallets);
        let _p69 = apart.then(|| p69(0b10));
        let waves = 1 + next(8) as u8;
        let per_wave = 1 + next(7) as u8;
        let mut all_decisions = vec![];
        for wv in 1..=waves {
            for k in 0..per_wave {
                let d = (wv - 1) * 8 + k + 1;
                w.decision(d, wv);
                all_decisions.push((d, wv));
            }
        }
        for (i, wl) in wallets.iter().enumerate() {
            let tdh = 1 + next(5_000);
            w.tdh(8, *wl, tdh);
            w.tdh(9, *wl, if i == 0 { next(tdh + 1) } else { next(3_000) });
        }
        w.activate(8);
        let grants = 1 + next(40) as u32;
        let mut covers = vec![];
        for n in 0..grants {
            let mut f = 0u8;
            let (mut ws, mut ds) = (vec![], vec![]);
            match next(6) {
                0 => f = flag::UNLIMITED,
                1 => f = flag::DECISIONS | (next(2) as u8 * flag::NIC),
                2 => f = flag::REP | (flag::NIC * next(2) as u8) | (flag::WAVE_REP * next(2) as u8),
                _ => {
                    let x = next(u64::from(waves)) as u8 + 1;
                    let with_wave = next(3) == 0;
                    if with_wave {
                        ws.push(x);
                    }
                    // Up to 4 decisions: mostly from wave x without its
                    // WAVE key, never from it with one (0x280A).
                    if !with_wave || next(2) == 0 {
                        for (d, wv) in &all_decisions {
                            let odds = if *wv == x { 2 } else { 6 };
                            if ds.len() < 4 && !(with_wave && *wv == x) && next(odds) == 0 {
                                ds.push(*d);
                            }
                        }
                    }
                    if ws.is_empty() && ds.is_empty() {
                        ds.push(all_decisions[0].0);
                    }
                    if next(2) == 0 {
                        f |= flag::REP;
                    }
                }
            }
            let sc = scope(f, &ws, &ds);
            let amount = 1 + next(1_000);
            let to = World::to(2 + (n % 4) as u8);
            w.grant(grant_id(n), &g(), to, &sc, amount, 0);
            let fam = sc.families();
            covers.push(Cover {
                grantee: to.1,
                rep: fam.rep,
                nic: fam.nic,
                wave_rep: fam.wave_rep,
                unlimited: f & flag::UNLIMITED != 0,
                all: f & flag::DECISIONS != 0,
                waves: sc.waves.clone(),
                decisions: sc.decisions.clone(),
            });
        }
        assert!(w.holder(PRINCIPAL, &g()).narrow_keys <= 64);
        if next(2) == 0 {
            w.settle_after_votes(8);
        }
        w.day(9);
        let c = cap::cap(&w.s, &w.held, &g()).unwrap();
        let t = if apart { cap::cap_wallets(&w.s, &w.held, &[wallet(G)]).unwrap() } else { c };
        let before: Vec<u64> = (0..grants).map(|n| w.amount(&grant_id(n))).collect();
        w.scan_day();
        let after: Vec<u64> = (0..grants).map(|n| w.amount(&grant_id(n))).collect();
        let sum = |amounts: &[u64], pick: &dyn Fn(&Cover) -> bool| -> u128 {
            covers.iter().zip(amounts).filter(|(cv, _)| pick(cv)).map(|(_, a)| u128::from(*a)).sum()
        };
        let family = |pick: &dyn Fn(&Cover) -> bool| sum(&after, pick);
        assert!(family(&|cv| cv.rep) <= c, "round {round}: REP over C");
        assert!(family(&|cv| cv.nic) <= c, "round {round}: NIC over C");
        assert!(family(&|cv| cv.wave_rep) <= c, "round {round}: wave REP over C");
        assert!(family(&|cv| cv.every()) <= t, "round {round}: B over T");
        for (d, wv) in &all_decisions {
            let (did, wid) = (decision_id(*d), wave_id(*wv));
            let total = family(&|cv| cv.counts_in(&did, &wid));
            assert!(total <= t, "round {round}: decision {d} at {total} over T {t}");
        }
        // decPeak stays at or above the exact peak, which keeps the next
        // day's over test sound.
        peak_bound(&w, round);
        // Untouched where nothing over reaches.
        let over = |pick: &dyn Fn(&Cover) -> bool, cap: u128| sum(&before, pick) > cap;
        for (i, cv) in covers.iter().enumerate() {
            let mut reached = (cv.rep && over(&|x| x.rep, c))
                || (cv.nic && over(&|x| x.nic, c))
                || (cv.wave_rep && over(&|x| x.wave_rep, c));
            for (d, wv) in &all_decisions {
                let (did, wid) = (decision_id(*d), wave_id(*wv));
                reached |= cv.counts_in(&did, &wid) && over(&|x| x.counts_in(&did, &wid), t);
            }
            if !reached {
                assert_eq!(after[i], before[i], "round {round}: grant {i} cut with nothing over");
            }
        }
        // The records are the sums of the grants: live out, held out, the
        // grant counts, and each grantee's in from its ACTIVE grants.
        let state: Vec<_> = (0..grants).map(|n| w.grant_of(&grant_id(n))).collect();
        let held: Vec<u64> = state.iter().map(|g| g.as_ref().map_or(0, |g| g.held)).collect();
        let active: Vec<u64> =
            state.iter().map(|g| g.as_ref().filter(|g| g.status == ACTIVE).map_or(0, |g| g.amount)).collect();
        let live = |g: &Option<crate::typed::PtdhGrant>| g.as_ref().is_some_and(|g| g.status != ENDED);
        let count = |pick: &dyn Fn(&Cover) -> bool| -> u32 {
            covers.iter().zip(&state).filter(|(cv, g)| pick(cv) && live(g)).count() as u32
        };
        let h = w.holder(PRINCIPAL, &g());
        assert_eq!(u128::from(h.out_rep), family(&|cv| cv.rep), "round {round}");
        assert_eq!(u128::from(h.out_nic), family(&|cv| cv.nic), "round {round}");
        assert_eq!(u128::from(h.out_u), family(&|cv| cv.unlimited), "round {round}");
        assert_eq!(u128::from(h.out_a), family(&|cv| cv.all), "round {round}");
        assert_eq!(u128::from(h.held_u), sum(&held, &|cv| cv.unlimited), "round {round}");
        assert_eq!(u128::from(h.held_a), sum(&held, &|cv| cv.all), "round {round}");
        let mut narrow: Vec<(u8, B32)> = all_decisions.iter().map(|(d, _)| (DECISION, decision_id(*d))).collect();
        narrow.extend((1..=waves).map(|wv| (WAVE, wave_id(wv))));
        for (kind, id) in &narrow {
            let lists = |cv: &Cover| if *kind == WAVE { cv.waves.contains(id) } else { cv.decisions.contains(id) };
            let o = w.out(&g(), *kind, id);
            let want = (family(&lists), sum(&held, &lists), count(&lists));
            assert_eq!((u128::from(o.amount), u128::from(o.held), o.grants), want, "round {round}: Out {kind} {id:?}");
        }
        for r in 2..6u8 {
            let who = identity(r);
            let mine = |cv: &Cover| cv.grantee == who;
            let hr = w.holder(PRINCIPAL, &who);
            assert_eq!(u128::from(hr.in_u), sum(&active, &|cv| mine(cv) && cv.unlimited), "round {round}");
            assert_eq!(u128::from(hr.in_a), sum(&active, &|cv| mine(cv) && cv.all), "round {round}");
            let mut records = u32::from(hr.in_u > 0) + u32::from(hr.in_a > 0);
            for (kind, id) in &narrow {
                let lists = |cv: &Cover| {
                    mine(cv) && if *kind == WAVE { cv.waves.contains(id) } else { cv.decisions.contains(id) }
                };
                let r_in = typed::get::<PtdhIn, _>(&w.s, &keys::ptdh_in(PRINCIPAL, &who, *kind, id)).unwrap();
                let grants = covers.iter().zip(&active).filter(|(cv, a)| lists(cv) && **a > 0).count() as u32;
                assert_eq!((u128::from(r_in.amount), r_in.grants), (sum(&active, &lists), grants), "round {round}");
                records += u32::from(r_in.grants > 0);
            }
            assert_eq!(hr.in_keys, records, "round {round}: inKeys of grantee {r}");
        }
        // Every cut settles: nothing held after the next vote scan.
        w.settle_after_votes(9);
        let h = w.holder(PRINCIPAL, &g());
        assert_eq!((h.held_u, h.held_a), (0, 0), "round {round}");
        for (kind, id) in &narrow {
            assert_eq!(w.out(&g(), *kind, id).held, 0, "round {round}");
        }
        // A second fall the next day: the same bounds hold again.
        let wallet_tdh: Vec<u64> = wallets.iter().map(|_| next(2_000)).collect();
        for (wl, tdh) in wallets.iter().zip(&wallet_tdh) {
            w.tdh(10, *wl, *tdh);
        }
        w.day(10);
        let c = cap::cap(&w.s, &w.held, &g()).unwrap();
        let t = if apart { cap::cap_wallets(&w.s, &w.held, &[wallet(G)]).unwrap() } else { c };
        w.scan_day();
        let now: Vec<u64> = (0..grants).map(|n| w.amount(&grant_id(n))).collect();
        let family = |pick: &dyn Fn(&Cover) -> bool| sum(&now, pick);
        assert!(family(&|cv| cv.rep).max(family(&|cv| cv.nic)).max(family(&|cv| cv.wave_rep)) <= c, "round {round}");
        for (d, wv) in &all_decisions {
            let (did, wid) = (decision_id(*d), wave_id(*wv));
            assert!(family(&|cv| cv.counts_in(&did, &wid)) <= t, "round {round}: day 10, decision {d}");
        }
        peak_bound(&w, round);
    }
}

/// The grantor's decPeak is at least its exact largest narrow total.
fn peak_bound(w: &World, round: usize) {
    let h = w.holder(PRINCIPAL, &g());
    let keys = narrow::walk(&w.s, &g(), h.narrow_keys).unwrap();
    assert!(u128::from(h.dec_peak) >= narrow::largest_total(&keys, false), "round {round}: decPeak below the peak");
}

// ---- The vote scan's start and the order in system work ----

#[test]
fn the_vote_scan_starts_after_the_grant_scan_or_at_the_bound_under_the_row_only() {
    use crate::params::{Block, Params};
    use crate::typed::{VoteScan, WavesImport};
    use chain_tx::rules::Rules;
    let wait = 7_200_000;
    for (rules, row) in [(Rules::row7_preview([0; 32]), false), (Rules::ptdh_preview([0; 32]), true)] {
        assert_eq!(rules.ptdh(), row);
        assert!(!row || rules.grant_scan_wait_ms == wait, "the row's entry sets 2 hours");
        let mut w = falling(1_000, 1_000);
        w.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[]), 10, 0);
        let done = WavesImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
        typed::put(&mut w.s, &keys::waves_import(), &done).unwrap();
        w.votes(8, None);
        w.day(9);
        // The grant scan of day 9 starts at 1,000 ms and is left in phase 2.
        w.now_ms = 1_000;
        assert_eq!(w.scan(1).units, vec![Unit::Checked]);
        assert_eq!(w.ptdh_scan().phase, GRANTORS);
        let params = Params::new(rules.clone());
        let ordinal = crate::EntryOrdinal::new();
        let started = |w: &mut World, at: u64| {
            let env =
                Env { block: Block { height: 5, time_ms: at }, params: &params, tdh: &w.held, entry_ordinal: &ordinal };
            let mut s = w.s.copy_full();
            crate::decisions::scan::run(&mut s, &env, 2_000_000).unwrap();
            typed::get::<VoteScan, _>(&s, &keys::vote_scan()).unwrap().finished_day == 9
        };
        assert_eq!(started(&mut w, 1_000 + wait - 1), !row, "row {row}: before the bound");
        assert!(started(&mut w, 1_000 + wait), "row {row}: at the bound");
        // Under the row the vote scan, once past the bound, goes first.
        w.votes(8, Some(9));
        assert_eq!(votes_first(&w.s, &rules), Ok(row));
        w.scan_day();
        assert_eq!(votes_first(&w.s, &rules), Ok(false), "the grant scan has caught up");
    }
}

#[test]
fn the_settle_skips_entries_whose_grant_is_gone_or_names_a_later_day() {
    let mut w = falling(1_000, 500);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 300, 0);
    // A PENDING grant revoked leaves state at once; its entry stays.
    assert_eq!(book::end(&mut w.s, &grant_id(2), 8), Ok(Ended::Deleted));
    assert_eq!(w.settle_after_votes(8), vec![settle::Unit::Skipped, settle::Unit::Activated]);
    // Day 9's cut takes D = 9; a revoke once day 9's vote scan has started
    // takes D = 10, so day 9's entry names an earlier day and is skipped.
    w.day(9);
    w.scan_day();
    assert_eq!((w.amount(&grant_id(1)), settle_day_of(&w, 1)), (500, 9));
    w.votes(8, Some(9));
    assert_eq!(book::end(&mut w.s, &grant_id(1), 9), Ok(Ended::Held));
    assert_eq!(settle_day_of(&w, 1), 10);
    assert_eq!(w.settle_after_votes(9), vec![settle::Unit::Skipped]);
    assert_eq!(w.grant_of(&grant_id(1)).unwrap().held, 600, "the cut and the revoke, held together");
    assert_eq!(w.settle_after_votes(10), vec![settle::Unit::ReleasedDeleted]);
    assert_eq!(w.grant_of(&grant_id(1)), None);
    assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &g())).unwrap());
}

// ---- Cursors clamped by deletions (P65 section 3, "Cursors") ----

#[test]
fn a_deletion_before_the_walk_clamps_the_reductions_cursor() {
    // PtdhReduce.next starts at grantsOut. A revoke that deletes a grant
    // before the walk's first unit must bring it to the shorter list, or
    // the walk would read past the list's end.
    let mut w = falling(1_000, 500);
    for n in 0..3 {
        w.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 300, 0);
    }
    w.grant(grant_id(3), &g(), World::to(3), &scope(flag::REP, &[], &[]), 100, 0);
    settle_then_fall(&mut w);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    let red = |w: &World| typed::get::<PtdhReduce, _>(&w.s, &keys::ptdh_reduce()).unwrap().next;
    assert_eq!(red(&w), 4);
    assert_eq!(book::end(&mut w.s, &grant_id(3), 9), Ok(Ended::Deleted));
    assert_eq!(red(&w), 3, "clamped to the three grants left");
    let rest: Vec<Unit> = (0..10).flat_map(|_| w.scan(1).units).collect();
    assert_eq!(rest, vec![Unit::Cut, Unit::Cut, Unit::Cut]);
    // 300 x 500 / 900, rounded down.
    assert_eq!([0, 1, 2].map(|n| w.amount(&grant_id(n))), [166, 166, 166]);
}

#[test]
fn a_grantor_leaving_before_phase_2_walks_clamps_its_cursor() {
    // Phase 2 starts with next = grantors. A grantor whose last grant goes
    // before the walk's first check must bring it to the shorter list.
    let mut w = World::new();
    for n in 1..=3 {
        w.identity(&identity(n), &[wallet(n)]);
        w.tdh(8, wallet(n), 100);
        w.tdh(9, wallet(n), 100);
    }
    w.activate(8);
    for n in 1..=3u8 {
        w.grant(grant_id(n.into()), &identity(n), World::to(9), &scope(flag::REP, &[], &[]), 10, 0);
    }
    w.grant(grant_id(4), &identity(1), World::to(9), &scope(flag::REP, &[], &[]), 10, 9);
    w.day(9);
    // The lapse is the block's first unit; the free moves to phase 2 fit
    // in the 3,000 RU left, the first check does not.
    let lapse = work().cursor() + units::end(0, false).price(prices());
    let one = w.scan(lapse + FREE_ROOM);
    assert_eq!((one.used, one.units), (lapse, vec![Unit::Lapsed]));
    let sc = w.ptdh_scan();
    assert_eq!((sc.phase, sc.next, sc.grantors), (GRANTORS, 3, 3));
    assert_eq!(book::end(&mut w.s, &grant_id(3), 9), Ok(Ended::Deleted));
    let sc = w.ptdh_scan();
    assert_eq!((sc.next, sc.grantors), (2, 2), "clamped");
    assert_eq!(w.scan_day(), vec![Unit::Checked, Unit::Checked]);
}

// ---- Prices: the check's two-step room test (P65 section 3, "Units") ----

#[test]
fn a_check_needs_room_for_a_worst_recompute_but_is_charged_only_what_runs() {
    // Two grantors, each with three DECISION keys and within T. A check's
    // room counts a recompute of every key with a write each; its charge
    // is the check alone when the grantor is not over.
    let mut w = World::new();
    for n in 1..=2u8 {
        w.identity(&identity(n), &[wallet(n)]);
        w.tdh(8, wallet(n), 1_000);
        w.tdh(9, wallet(n), 1_000);
    }
    for d in 1..=3 {
        w.decision(d, d);
    }
    w.activate(8);
    for n in 1..=2u8 {
        for d in 1..=3u8 {
            let id = grant_id(u32::from(n) * 10 + u32::from(d));
            w.grant(id, &identity(n), World::to(9), &scope(0, &[], &[d]), 100, 0);
        }
    }
    w.day(9);
    let check = work().check(1, 0);
    let room = work().check(1, 3);
    assert!(room > check);
    // Room for the first check's charge and the second's room, less one.
    let cursor = work().cursor();
    let one = w.scan(cursor + check + room - 1);
    assert_eq!((one.used, one.units), (cursor + check, vec![Unit::Checked]), "the second check waits");
    let two = w.scan(room);
    assert_eq!((two.used, two.units), (cursor + check, vec![Unit::Checked]));
    // Over on the decision side, the recompute runs and is charged for
    // its 3 narrow keys.
    let mut v = falling(1_000, 500);
    v.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    v.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 100, 0);
    v.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[3]), 100, 0);
    v.day(9);
    let r = v.scan(1);
    assert_eq!((r.used, r.units), (cursor + work().check(1, 3), vec![Unit::Reduced]));
}

#[test]
fn decpeak_after_a_cut_is_the_ceiling() {
    // decPeak = ceil(decPeak x numDec / denDec): 700 x 333 / 1,000 = 233.1,
    // stored as 234, still at or above the narrow total the cut leaves.
    let mut w = falling(1_000, 333);
    w.grant(grant_id(1), &g(), World::to(2), &scope(flag::UNLIMITED, &[], &[]), 300, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 700, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[2]), 200, 0);
    w.day(9);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    assert_eq!(w.holder(PRINCIPAL, &g()).dec_peak, 234);
    w.scan_day();
    assert_eq!(w.amount(&grant_id(2)), 233);
    assert!(w.out(&g(), DECISION, &decision_id(1)).amount <= 234);
}

// ---- grantorAt, used and the day lists (P65 draft A's added vectors) ----

#[test]
fn a_leaving_grantor_gets_grantor_at_0_and_an_ending_grant_used_0() {
    // Grantor 2 sits at PtdhGrantorAt 1 and also holds an ACTIVE grant from
    // grantor 3, so its holder stays when its own last grant goes.
    let mut w = falling(1_000, 1_000);
    for n in [2u8, 3] {
        w.identity(&identity(n), &[wallet(n)]);
        w.tdh(8, wallet(n), 1_000);
    }
    w.grant(grant_id(1), &g(), World::to(9), &scope(flag::REP, &[], &[1]), 100, 0);
    w.grant(grant_id(2), &identity(2), World::to(9), &scope(flag::NIC, &[], &[]), 50, 0);
    w.grant(grant_id(3), &identity(3), World::to(2), &scope(0, &[], &[2]), 70, 0);
    w.settle_after_votes(8);
    assert_eq!(w.holder(PRINCIPAL, &identity(2)).grantor_at, 1);
    assert_eq!(book::end(&mut w.s, &grant_id(2), 8), Ok(Ended::Deleted));
    let h2 = w.holder(PRINCIPAL, &identity(2));
    assert_eq!((h2.grants_out, h2.grantor_at, h2.in_keys), (0, 0, 1));
    // Grantor 3 moved into index 1.
    assert_eq!(w.holder(PRINCIPAL, &identity(3)).grantor_at, 1);
    // Ratings a grantee set under grant 1 count in its and the summary's
    // used; ending the grant zeroes both.
    let mut g1 = w.grant_of(&grant_id(1)).unwrap();
    g1.used_rep = 40;
    typed::put(&mut w.s, &keys::ptdh_grant(&grant_id(1)), &g1).unwrap();
    let mut h = w.holder(PRINCIPAL, &g());
    h.used_rep = 40;
    crate::ptdh::put_holder(&mut w.s, PRINCIPAL, &g(), &h).unwrap();
    assert_eq!(book::end(&mut w.s, &grant_id(1), 8), Ok(Ended::Held));
    let g1 = w.grant_of(&grant_id(1)).unwrap();
    assert_eq!((g1.status, g1.used_rep, g1.held), (ENDED, 0, 100));
    let h = w.holder(PRINCIPAL, &g());
    assert_eq!((h.used_rep, h.out_rep), (0, 0));
}

#[test]
fn a_day_lists_count_goes_with_entry_0_and_marks_the_walk() {
    // P65 section 3, "Day lists": at cursor 0 a present count means the
    // walk has not begun, an absent one that it is over.
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 10, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 10, 0);
    let count = |w: &World| typed::get::<crate::typed::PtdhListCount, _>(&w.s, &keys::ptdh_list_count(SETTLE, 8));
    let list = |w: &World, i: u32| records::exists(&w.s, &keys::ptdh_list(SETTLE, 8, i)).unwrap();
    w.votes(8, None);
    let sc = w.ptdh_scan();
    assert_eq!((sc.settle_cursor, sc.settle_next, count(&w).unwrap().count), (8, 0, 2), "not begun");
    assert_eq!(w.settle(1).units, vec![settle::Unit::Activated]);
    assert_eq!((w.ptdh_scan().settle_next, count(&w).unwrap().count, list(&w, 1), list(&w, 0)), (1, 2, false, true));
    assert_eq!(w.settle(1).units, vec![settle::Unit::Activated]);
    let sc = w.ptdh_scan();
    assert_eq!((sc.settle_cursor, sc.settle_next, list(&w, 0)), (8, 0, false));
    assert!(!records::exists(&w.s, &keys::ptdh_list_count(SETTLE, 8)).unwrap(), "walked");
    // A free step moves the cursor on.
    assert_eq!(w.settle(0).units, vec![]);
    assert_eq!(w.ptdh_scan().settle_cursor, 9);
}

// ---- A wallet grantee bound to its own grantor ----

#[test]
fn a_wallet_grantee_bound_to_its_grantor_keeps_one_holder_consistent() {
    // A wallet that receives g's grant and later binds to g puts its mask
    // bit on g's own PtdhHolder, which the same revoke also moves.
    let mut w = falling(1_000, 1_000);
    let to = World::to_wallet(wallet(77));
    w.grant(grant_id(1), &g(), to, &scope(0, &[], &[1]), 100, 0);
    w.settle_after_votes(8);
    // The binding upkeep (P65 section 3): bound at index 1, its bit set.
    crate::bindings::bind(&mut w.s, &g(), &wallet(77), 1, [0x77; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
    let mut h = w.holder(PRINCIPAL, &g());
    h.receiving_mask = 0b10;
    crate::ptdh::put_holder(&mut w.s, PRINCIPAL, &g(), &h).unwrap();
    assert_eq!(book::end(&mut w.s, &grant_id(1), 9), Ok(Ended::Held));
    let h = w.holder(PRINCIPAL, &g());
    assert_eq!((h.receiving_mask, h.grants_out, h.narrow_keys), (0, 1, 1));
    assert_eq!(w.out(&g(), DECISION, &decision_id(1)).held, 100);
    w.settle_after_votes(9);
    assert!(!records::exists(&w.s, &keys::ptdh_holder(PRINCIPAL, &g())).unwrap());
}

// ---- Slot processing and system work ----

#[test]
fn the_row_activates_at_its_entrys_first_slot_only() {
    use chain_tx::rules::Rules;
    use chain_tx::schedule::{Entry, Schedule};
    let before = Rules::row7_preview([0; 32]);
    let row = Rules::ptdh_preview([0; 32]);
    let x = 10 * u64::from(before.slots_per_epoch);
    let entries = vec![
        Entry::new(before.version, before.params(), 0, 0),
        Entry::new(row.version, row.params(), x, x * u64::from(before.slot_ms)),
    ];
    let sched = Schedule::new(entries, [0; 32]);
    assert!(sched.rules_at(x).unwrap().ptdh() && !sched.rules_at(x - 1).unwrap().ptdh());
    let starts: Vec<u64> = (1..3 * x).filter(|s| row_starts_at(&sched, *s).unwrap()).collect();
    assert_eq!(starts, vec![x]);
    let lone = Rules::ptdh_preview([0; 32]);
    let sched = Schedule::new(vec![Entry::new(lone.version, lone.params(), 0, 0)], [0; 32]);
    assert!((1..x).all(|s| !row_starts_at(&sched, s).unwrap()), "in force from entry 0: no activation slot");
}

/// System work under the pTDH row's rule set, one block at `time_ms`.
fn system_block(w: &mut World, time_ms: u64) -> crate::system::SystemRun {
    use crate::consensus::Cx8;
    use crate::params::{Block, Params};
    let params = Params { activation_day: 8, ..Params::new(chain_tx::rules::Rules::ptdh_preview([0; 32])) };
    let sched = params.lone_schedule().map_rule_sets(|_| params.rules.clone());
    let slot = sched.slot_at_ms(time_ms).unwrap();
    let ordinal = crate::EntryOrdinal::new();
    let env = Env { block: Block { height: 10, time_ms }, params: &params, tdh: &w.held, entry_ordinal: &ordinal };
    let mut s = w.s.copy_full();
    let r = crate::system::run(&mut s, &env, &Cx8::bare(&sched, slot)).unwrap();
    w.s = s;
    r
}

fn waves_imported(w: &mut World) {
    let done = crate::typed::WavesImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
    typed::put(&mut w.s, &keys::waves_import(), &done).unwrap();
}

#[test]
fn one_block_runs_the_grant_scan_then_the_vote_scan_then_the_settle() {
    // Grants made on day 9 before its vote scan settle after it. In one
    // block the grant scan of day 9 cuts and finishes, so the vote scan of
    // day 9 may start and finish there, and the settle after the queue
    // then activates the grants. In any other order the block would leave
    // them PENDING.
    let mut w = falling(1_000, 500);
    waves_imported(&mut w);
    w.votes(8, None);
    w.day(9);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 300, 0);
    let r = system_block(&mut w, 9 * 86_400_000);
    assert!(r.grants > 0 && r.grant_settle > 0, "{r:?}");
    assert_eq!(w.ptdh_scan().finished_day, 9);
    assert_eq!(typed::get::<crate::typed::VoteScan, _>(&w.s, &keys::vote_scan()).unwrap().finished_day, 9);
    let (g1, g2) = (w.grant_of(&grant_id(1)).unwrap(), w.grant_of(&grant_id(2)).unwrap());
    assert_eq!((g1.status, g1.amount, g2.status), (ACTIVE, 500, ACTIVE));
    assert_eq!(in_of(&w, World::to(2), DECISION, &decision_id(1)), 500);
}

#[test]
fn past_the_bound_the_vote_scans_units_run_first() {
    // The vote scan of day 9 started at the bound while the grant scan of
    // day 9 is still cutting. Its units come first in the block, so the
    // grant scan gets only its first unit; in the usual order it would
    // finish its three cuts first.
    let mut w = falling(1_000, 500);
    waves_imported(&mut w);
    for n in 0..3 {
        w.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 300, 0);
    }
    settle_then_fall(&mut w);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    // Budgets of an ENDED decision: each check takes one off the list, and
    // there are more of them than a block's budget holds.
    w.decision(9, 9);
    let d9 = decision_id(9);
    let mut ended = typed::get::<crate::typed::Decision, _>(&w.s, &keys::decision(&d9)).unwrap();
    ended.status = decision_status::ENDED;
    typed::put(&mut w.s, &keys::decision(&d9), &ended).unwrap();
    let voters = 400u32;
    for i in 0..voters {
        let mut voter = [0x70; 32];
        voter[28..].copy_from_slice(&i.to_be_bytes());
        let at = crate::typed::VoterAt { voter, decision_id: d9 };
        typed::put(&mut w.s, &keys::voter_at(i), &at).unwrap();
        let b = crate::typed::VoterBudget { spent: 1, active_votes: 1, scan_index: i, ..Default::default() };
        typed::put(&mut w.s, &keys::voter_budget(&voter, &d9), &b).unwrap();
    }
    let vs = crate::typed::VoteScan { voters, scan_day: 9, scanning: 1, scan_next: voters, finished_day: 8 };
    typed::put(&mut w.s, &keys::vote_scan(), &vs).unwrap();
    let r = system_block(&mut w, 9 * 86_400_000 + 7_200_000);
    let red = typed::get::<PtdhReduce, _>(&w.s, &keys::ptdh_reduce()).unwrap();
    assert_eq!(red.next, 2, "the grant scan's first unit alone: {r:?}");
    let left = typed::get::<crate::typed::VoteScan, _>(&w.s, &keys::vote_scan()).unwrap().scan_next;
    assert!(left > 0 && left < voters - 50, "the vote scan took the budget first: {left} left");
    assert!(r.votes > r.grants);
}

#[test]
fn totals_exactly_at_c_and_t_are_not_cut() {
    // The over tests are strict (P65 section 8): a contest at T and a
    // budget family at C stay whole.
    let mut w = falling(1_000, 600);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[2]), 600, 0);
    w.grant(grant_id(3), &g(), World::to(4), &scope(flag::REP, &[], &[]), 600, 0);
    w.day(9);
    assert_eq!(w.scan_day(), vec![Unit::Checked]);
    assert_eq!([1, 2, 3].map(|n| w.amount(&grant_id(n))), [600, 600, 600]);
    assert!(!records::exists(&w.s, &keys::ptdh_reduce()).unwrap());
}

// ---- Clamps that must not fire ----

#[test]
fn a_deletion_elsewhere_leaves_a_reductions_cursor_alone() {
    // Only a removal from the reduced grantor's own list clamps PtdhReduce.
    let mut w = falling(1_000, 500);
    let h = identity(7);
    w.identity(&h, &[wallet(7)]);
    w.tdh(8, wallet(7), 500);
    w.tdh(9, wallet(7), 500);
    for n in 0..3 {
        w.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 300, 0);
    }
    w.grant(grant_id(9), &h, World::to(2), &scope(flag::REP, &[], &[]), 100, 0);
    settle_then_fall(&mut w);
    // Grantor h (index 1) is checked first, then g's reduction starts.
    assert_eq!(w.scan(1).units, vec![Unit::Checked]);
    assert_eq!(w.scan(1).units, vec![Unit::Reduced]);
    assert_eq!(book::end(&mut w.s, &grant_id(9), 9), Ok(Ended::Deleted));
    let red = typed::get::<PtdhReduce, _>(&w.s, &keys::ptdh_reduce()).unwrap();
    assert_eq!((red.grantor, red.next), (g(), 3), "h's list, not g's");
    w.scan_day();
    assert_eq!([0, 1, 2].map(|n| w.amount(&grant_id(n))), [166, 166, 166]);
}

#[test]
fn the_lent_cursor_moves_only_for_the_taken_identitys_list() {
    let mut w = lent_world();
    let h = identity(7);
    w.identity(&h, &[wallet(7)]);
    w.tdh(8, wallet(7), 500);
    w.tdh(9, wallet(7), 500);
    w.grant(grant_id(20), &h, World::to(2), &scope(flag::REP, &[], &[]), 50, 0);
    queue(&mut w, &[g()]);
    let _p69 = p69(0);
    // Before any entry is taken, a deletion from the head identity's list
    // leaves the sentinel alone.
    assert_eq!(book::end(&mut w.s, &grant_id(3), 9), Ok(Ended::Deleted));
    assert_eq!(w.ptdh_scan().lent_next, LENT_NEXT_NONE);
    while w.ptdh_scan().lent_next == LENT_NEXT_NONE {
        w.scan(1);
    }
    assert_eq!(w.ptdh_scan().lent_next, 3);
    // Another identity's deletion leaves the taken entry's cursor alone.
    assert_eq!(book::end(&mut w.s, &grant_id(20), 9), Ok(Ended::Deleted));
    assert_eq!(w.ptdh_scan().lent_next, 3);
    let rest = w.scan_day();
    assert_eq!(rest[..4], [Unit::LentEnded, Unit::LentVotesEnded, Unit::LentEnded, Unit::LentDone][..]);
}

// ---- Lapse entries that don't act, and a votesEnded grant in a cut ----

#[test]
fn a_lapse_entry_of_a_gone_or_ended_grant_is_skipped() {
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 100, 9);
    w.grant(grant_id(2), &g(), World::to(3), &scope(0, &[], &[1]), 100, 9);
    w.settle_after_votes(8);
    w.grant(grant_id(3), &g(), World::to(4), &scope(0, &[], &[1]), 100, 9);
    // Grant 2 revoked while ACTIVE: ENDED, its amount held. Grant 3
    // revoked while PENDING: gone.
    assert_eq!(book::end(&mut w.s, &grant_id(2), 8), Ok(Ended::Held));
    assert_eq!(book::end(&mut w.s, &grant_id(3), 8), Ok(Ended::Deleted));
    w.day(9);
    let units = w.scan_day();
    assert_eq!(units[..3], [Unit::LapseSkipped, Unit::LapseSkipped, Unit::Lapsed][..]);
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().held, 100, "not lapsed again");
}

#[test]
fn a_votes_ended_grant_takes_only_its_budget_ratios() {
    // After a lent cut, a mixed grant's decision key no longer counts it
    // (P65 section 3, votesEnded): a reduction of that contest leaves it
    // whole while its budget family is within C.
    let mut w = falling(1_000, 1_000);
    w.tdh(10, wallet(G), 500);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 1_000, 0);
    w.settle_after_votes(8);
    w.grant(grant_id(2), &g(), World::to(3), &scope(flag::REP, &[], &[1]), 500, 0);
    w.day(9);
    // Grant 2's decision side ends as phase 3 ends it.
    assert_eq!(book::end_votes(&mut w.s, &grant_id(2), 9), Ok(book::LentOutcome::VotesEnded));
    w.scan_day();
    assert_eq!(w.grant_of(&grant_id(2)).unwrap().votes_ended, 1);
    w.settle_after_votes(9);
    w.day(10);
    w.scan_day();
    // Decision 1: grant 1's 1,000 over T 500, ratio 0.5. Grant 2's REP 500
    // is within C 500.
    assert_eq!((w.amount(&grant_id(1)), w.amount(&grant_id(2))), (500, 500));
}

#[test]
fn each_unit_is_priced_by_its_kind_and_the_block_pays_its_cursor_once() {
    // P65 section 12 and the prices lane's units: each unit priced before
    // it runs from its grant's narrow keys and grantee; a step's first unit
    // in a block also pays PtdhScan, Meta and VoteScan, which the later
    // ones reuse.
    let (p, cursor) = (prices(), work().cursor());
    // Two activations in one settle block: the cursor once.
    let mut w = falling(1_000, 1_000);
    w.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 10, 0);
    w.grant(grant_id(2), &g(), World::to_wallet(wallet(30)), &scope(0, &[], &[1, 2]), 10, 0);
    w.votes(8, None);
    let both = w.settle(2_000_000);
    assert_eq!(both.units, vec![settle::Unit::Activated, settle::Unit::Activated]);
    let activations = units::activation(1, false).price(p) + units::activation(2, true).price(p);
    assert_eq!(both.used, cursor + activations);
    // A release, which may delete an ENDED grant, at release(k).
    assert_eq!(book::end(&mut w.s, &grant_id(1), 8), Ok(Ended::Held));
    w.votes(9, None);
    let released = w.settle(2_000_000);
    assert_eq!(
        (released.units, released.used),
        (vec![settle::Unit::ReleasedDeleted], cursor + units::release(1).price(p))
    );
    // The walk: a grant kept at walked(k), cut at end(k, wallet), skipped at
    // walk_skipped; the check alone, a grantor within its caps.
    let mut v = falling(1_000, 500);
    v.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 600, 0);
    v.grant(grant_id(2), &g(), World::to(3), &scope(flag::NIC, &[], &[]), 10, 0);
    v.day(9);
    assert_eq!(v.scan(1).units, vec![Unit::Reduced]);
    let kept = v.scan(1);
    assert_eq!((kept.units, kept.used), (vec![Unit::Kept], cursor + units::walked(0).price(p)));
    let cut = v.scan(1);
    assert_eq!((cut.units, cut.used), (vec![Unit::Cut], cursor + units::end(1, false).price(p)));
    // A kept grant with a narrow key, in a reduction none of its families
    // is in: walked(1), its one Out read.
    let mut y = falling(1_000, 500);
    y.grant(grant_id(1), &g(), World::to(2), &scope(flag::REP, &[], &[]), 600, 0);
    y.grant(grant_id(2), &g(), World::to(3), &scope(flag::NIC, &[], &[1]), 100, 0);
    y.day(9);
    assert_eq!(y.scan(1).units, vec![Unit::BudgetReduced], "REP over C, the decision side within T");
    let kept = y.scan(1);
    assert_eq!((kept.units, kept.used), (vec![Unit::Kept], cursor + units::walked(1).price(p)));
    assert_eq!((y.scan(1).units, y.amount(&grant_id(2))), (vec![Unit::Cut], 100));
}

/// A block of several units pays the block's first reads once, with its
/// first unit: phase 3 in one block, after the check and the queue check.
#[test]
fn a_block_of_several_units_pays_its_first_reads_once() {
    let (p, cursor) = (prices(), work().cursor());
    let mut w = lent_world();
    queue(&mut w, &[identity(40), g()]);
    let _p69 = p69(0);
    assert_eq!(w.scan(1).units, vec![Unit::Checked]);
    assert_eq!(w.scan(1).units, vec![PASS]);
    let all = w.scan(2_000_000);
    let want = [
        Unit::Dropped,
        Unit::Taken,
        Unit::LentEnded,
        Unit::LentSkipped,
        Unit::LentVotesEnded,
        Unit::LentEnded,
        Unit::LentDone,
    ];
    assert_eq!(all.units, want);
    // The first reads are PtdhScan, Meta and VoteScan, decoded: 12,100.
    assert_eq!(cursor, units::block_start().price(p));
    assert_eq!(cursor, 12_100);
    let entry = units::gone_entry().price(p) + units::take_entry().price(p) + units::end_entry().price(p);
    let grants = 3 * units::end(1, false).price(p) + units::lent_passed().price(p);
    assert_eq!(all.used, cursor + entry + grants);
}

#[test]
fn phase_3_and_skip_units_are_priced_as_the_prices_lane_names_them() {
    let (p, cursor) = (prices(), work().cursor());
    let one = |w: &mut World| {
        let r = w.scan(1);
        assert_eq!(r.units.len(), 1, "{:?}", r.units);
        (r.units[0], r.used - cursor)
    };
    // Phase 3, one unit a block: a gone identity's entry, then g's walk down
    // grants 4 (PENDING, decision 3), 3 (REP-only, passed), 2 (mixed) and 1
    // (decision 1), and the entry's end.
    let mut w = lent_world();
    queue(&mut w, &[identity(40), g()]);
    let _p69 = p69(0);
    assert_eq!(one(&mut w).0, Unit::Checked);
    assert_eq!(one(&mut w), (PASS, units::queue_check().price(p)));
    assert_eq!(one(&mut w), (Unit::Dropped, units::gone_entry().price(p)));
    assert_eq!(one(&mut w), (Unit::Taken, units::take_entry().price(p)));
    let end1 = units::end(1, false).price(p);
    assert_eq!(one(&mut w), (Unit::LentEnded, end1));
    assert_eq!(one(&mut w), (Unit::LentSkipped, units::lent_passed().price(p)));
    assert_eq!(one(&mut w), (Unit::LentVotesEnded, end1));
    assert_eq!(one(&mut w), (Unit::LentEnded, end1));
    assert_eq!(one(&mut w), (Unit::LentDone, units::end_entry().price(p)));
    // A LAPSE entry of a gone grant and a lapse of a wallet grantee's grant.
    let mut v = falling(1_000, 1_000);
    v.grant(grant_id(1), &g(), World::to(2), &scope(0, &[], &[1]), 10, 9);
    v.grant(grant_id(2), &g(), World::to_wallet(wallet(50)), &scope(0, &[], &[1, 2]), 10, 9);
    assert_eq!(book::end(&mut v.s, &grant_id(1), 8), Ok(Ended::Deleted));
    v.day(9);
    assert_eq!(one(&mut v), (Unit::Lapsed, units::end(2, true).price(p)));
    assert_eq!(one(&mut v), (Unit::LapseSkipped, units::skip().price(p)));
    // A settle entry of a gone grant.
    v.votes(9, None);
    let skipped = v.settle(1);
    assert_eq!((skipped.units, skipped.used), (vec![settle::Unit::Skipped], cursor + units::skip().price(p)));
    // A grantor checked already this scan, and a walked grant cut that day.
    let mut x = falling(1_000, 500);
    for n in 0..3 {
        x.grant(grant_id(n), &g(), World::to(2), &scope(0, &[], &[1]), 300, 0);
    }
    x.day(9);
    assert_eq!(one(&mut x).0, Unit::Reduced);
    assert_eq!(one(&mut x).0, Unit::Cut);
    // Grant 0 is revoked (PENDING: gone); grant 2, already cut, moves into
    // its place and is met again.
    assert_eq!(book::end(&mut x.s, &grant_id(0), 9), Ok(Ended::Deleted));
    assert_eq!(one(&mut x).0, Unit::Cut);
    assert_eq!(one(&mut x), (Unit::WalkSkipped, units::walk_skipped().price(p)));
    // Phase 2's cursor put back on g, which this scan has checked.
    let sc = x.ptdh_scan();
    typed::put(&mut x.s, &keys::ptdh_scan(), &PtdhScan { next: 1, ..sc }).unwrap();
    assert_eq!(one(&mut x), (Unit::GrantorSkipped, units::grantor_skipped().price(p)));
}
