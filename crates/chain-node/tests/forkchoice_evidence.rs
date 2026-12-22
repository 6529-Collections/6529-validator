//! The keys an item of evidence marks ([`evidence_keys`], 8.8's evidence
//! with D114's account-wide marks), each rule on its own, and a mark that
//! outlives the roster list it was read in.
//!
//! The rules follow the spec lane's ruling on a dropped list, as the Lean
//! model at v5 does: an item with either list gone marks nothing, and a key
//! is a signer only when its vote's list carries it. Only CHAIN-SPEC 8.8's
//! text and its reference lag, marking every key both votes
//! name.

mod forkchoice_common;

use chain_node::sm::forkchoice::trace::{Evidence, TraceBundle, TraceRoster};
use chain_node::sm::forkchoice::{evidence_keys, Event, NewBlock, Options, Roster, RosterList};
use forkchoice_common::{bundle_id, r, Case, Runner, TraceStep, B32};

const NONE: Vec<B32> = Vec::new();

/// A roster list from (key, account) pairs, stand-ins.
fn list(pairs: &[(u64, u64)]) -> RosterList {
    pairs.iter().map(|(k, a)| (r(*k), r(*a))).collect()
}

fn keys(ks: &[u64]) -> Vec<B32> {
    ks.iter().map(|k| r(*k)).collect()
}

/// Each key its own account.
fn own(ks: &[u64]) -> RosterList {
    ks.iter().map(|k| (r(*k), r(*k))).collect()
}

#[test]
fn the_proven_keys_are_those_both_votes_name() {
    let l = own(&[101, 102, 103, 104]);
    let got = evidence_keys(&keys(&[101, 103]), Some(&l), &keys(&[103, 104]), Some(&l));
    assert_eq!(got, keys(&[103]), "101 signed a alone and 104 b alone");
}

#[test]
fn a_proven_key_brings_its_accounts_keys_in_each_list() {
    // Day 1's list carries 101 and 102 under account 201; day 2's carries
    // 101 and 104 under it. Proving 101 marks all three (D114).
    let day1 = list(&[(101, 201), (102, 201), (103, 103)]);
    let day2 = list(&[(101, 201), (104, 201), (103, 103)]);
    let got = evidence_keys(&keys(&[101]), Some(&day1), &keys(&[101]), Some(&day2));
    assert_eq!(got, keys(&[101, 102, 104]));
}

#[test]
fn a_foreign_signer_marks_nothing() {
    // Key 109 is in neither list: on the wire no index names it.
    let l = own(&[101, 102]);
    assert_eq!(evidence_keys(&keys(&[109]), Some(&l), &keys(&[109]), Some(&l)), NONE);
}

#[test]
fn an_account_found_through_either_list_expands_in_both() {
    // 101 is account 201's on day 1 and account 301's on day 2. Both
    // accounts leave fork choice, each with its keys in both lists: 201's
    // 104 on day 2 and 301's 105 on day 1 are marked, though neither account
    // carries a proven key in that list. Account 401's 106 is not.
    let day1 = list(&[(101, 201), (102, 201), (105, 301), (106, 401)]);
    let day2 = list(&[(101, 301), (103, 301), (104, 201), (106, 401)]);
    let got = evidence_keys(&keys(&[101]), Some(&day1), &keys(&[101]), Some(&day2));
    assert_eq!(got, keys(&[101, 102, 103, 104, 105]));
}

#[test]
fn one_list_absent_marks_nothing() {
    let l = list(&[(101, 201), (102, 201)]);
    let a = keys(&[101]);
    assert_eq!(evidence_keys(&a, None, &a, Some(&l)), NONE);
    assert_eq!(evidence_keys(&a, Some(&l), &a, None), NONE);
}

#[test]
fn both_lists_absent_mark_nothing() {
    let a = keys(&[101, 102]);
    assert_eq!(evidence_keys(&a, None, &a, None), NONE);
}

#[test]
fn both_lists_held_mark_the_proven_keys_and_their_accounts() {
    let l = list(&[(101, 201), (102, 201), (103, 103), (104, 104)]);
    let got = evidence_keys(&keys(&[101, 103]), Some(&l), &keys(&[101, 103]), Some(&l));
    assert_eq!(got, keys(&[101, 102, 103]));
}

#[test]
fn a_key_both_votes_name_that_a_held_list_lacks_marks_nothing() {
    // 102 is named in both a and b, but day 2's list doesn't carry it: it
    // signed nothing there. 101 is proven.
    let day1 = own(&[101, 102]);
    let day2 = own(&[101]);
    let got = evidence_keys(&keys(&[101, 102]), Some(&day1), &keys(&[101, 102]), Some(&day2));
    assert_eq!(got, keys(&[101]));
}

/// The traces' world, with keys 101 and 102 one account's, 201, and epoch
/// 0's list held until epoch 4.
fn dropping() -> Case {
    let slices = [(101, 10), (102, 20), (103, 30), (104, 40), (105, 50)].iter().map(|(k, s)| (r(*k), *s)).collect();
    let roster = TraceRoster {
        accounts: [(r(101), r(201)), (r(102), r(201))].into_iter().collect(),
        dropped_from: Some(4),
        ..TraceRoster::new(0, Roster { w: 150, slots_per_epoch: 2, slices })
    };
    Case {
        id: "evidence".into(),
        about: String::new(),
        clock: chain_node::sm::forkchoice::FixedClock {
            genesis_ms: 0,
            slot_ms: 30_000,
            slots_per_epoch: 2,
            values: chain_node::sm::forkchoice::Values {
                vote_deadline_ms: 17_000,
                proposer_boost_window_bps: 10_000,
                proposer_boost_pct: 40,
                restart_age_bound_ms: None,
                backup_delay_ms: 0,
                block_send_ms: 0,
            },
        }
        .into(),
        anchor: r(1),
        start_ms: 0,
        rosters: vec![roster],
        release: None,
        options: Options::default(),
        marks_stored: false,
        bundles_stored: false,
        steps: vec![],
    }
}

#[test]
fn a_mark_made_while_the_list_was_held_outlives_its_drop_and_a_restart() {
    // Block 2's FAULTS item proves 101 in epoch 0's list: 101 and 102 are
    // marked. In epoch 4 the list is gone, and the same item read again
    // marks nothing; the marks stay, on disk too, across a restart.
    let mut run = Runner::new(&dropping(), Options::default());
    run.event(Event::Tick { time_ms: 30_500 });
    let item = Evidence { a: keys(&[101]), b: keys(&[101]), epochs: Some((0, 0)) };
    let two = NewBlock { root: r(2), slot: 1, parent: r(1), arrival_ms: 30_500, ..NewBlock::default() };
    run.run(&TraceStep::Block(Box::new(two), vec![item.clone()]));
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), keys(&[101, 102]));
    assert_eq!(run.saved.marks.iter().flatten().map(|(k, _)| *k).collect::<Vec<_>>(), keys(&[101, 102]));
    run.event(Event::Tick { time_ms: 240_100 });
    assert_eq!(run.current_epoch(), 4);
    assert_eq!(run.rec.marks(&item, 0, 4), NONE, "epoch 0's list is gone");
    run.run(&TraceStep::Evidence(item));
    run.restart(240_200, &[]).expect("a restart");
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), keys(&[101, 102]));
}

/// Two days' rosters: on day 0's (epoch 0) keys 101 and 102 are account
/// 201's, on day 1's (epoch 1 on) 101 and 103 are; no list is dropped.
fn two_lists() -> Case {
    let slices = |ks: &[(u64, u64)]| ks.iter().map(|(k, s)| (r(*k), *s)).collect();
    let accounts = |ks: &[(u64, u64)]| ks.iter().map(|(k, a)| (r(*k), r(*a))).collect();
    let day0 = TraceRoster {
        accounts: accounts(&[(101, 201), (102, 201)]),
        ..TraceRoster::new(
            0,
            Roster { w: 150, slots_per_epoch: 2, slices: slices(&[(101, 10), (102, 20), (104, 120)]) },
        )
    };
    let day1 = TraceRoster {
        accounts: accounts(&[(101, 201), (103, 201)]),
        ..TraceRoster::new(
            1,
            Roster { w: 150, slots_per_epoch: 2, slices: slices(&[(101, 10), (103, 20), (104, 120)]) },
        )
    };
    Case { rosters: vec![day0, day1], ..dropping() }
}

fn bundle(name: &str, a: &[u64], b: &[u64], epochs: (u64, u64)) -> TraceBundle {
    let bytes = name.as_bytes().to_vec();
    TraceBundle {
        id: bundle_id(&bytes),
        bytes,
        evidence: Evidence { a: keys(a), b: keys(b), epochs: Some(epochs) },
        day: 0,
    }
}

#[test]
fn a_unions_account_keys_stay_marked_across_a_restart() {
    // A bundle proves key 101 in day 0's list, where account 201 also holds
    // 102: the union marks both. A second bundle of another pair proves 101
    // again, its b vote in day 1's list, where 201 holds 103: its proven
    // key adds nothing, so the holding keeps no record of it, but 103 joins
    // the marked set. A restart takes the marks from the holding's file:
    // 102 and 103 stay marked, though the holding's proven union is 101.
    let mut run = Runner::new(&two_lists(), Options::default());
    run.event(Event::Tick { time_ms: 60_100 });
    run.run(&TraceStep::Bundle(bundle("6529 bundle P", &[101], &[101], (0, 0))));
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), keys(&[101, 102]));
    run.run(&TraceStep::Bundle(bundle("6529 bundle Q", &[101], &[101], (0, 1))));
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), keys(&[101, 102, 103]));
    let q = bundle_id(b"6529 bundle Q");
    assert!(run.hold.record(&(q, q)).is_none(), "no record kept");
    assert_eq!(run.hold.days()[&0], keys(&[101]).into_iter().collect());
    run.restart(60_200, &[]).expect("a restart");
    assert_eq!(run.store().equivocators().collect::<Vec<_>>(), keys(&[101, 102, 103]));
}
