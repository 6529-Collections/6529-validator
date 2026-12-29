//! The engine-backed routes over hand-made reads: the totals' identities,
//! the ledger's days, the roster run, today, the keys' shares, the
//! incident and `GET /chain`'s figures. Each case is written from P61 7.x
//! and 8.x, API-SAMPLES 1-3 and chain-fe's contract; the parity test
//! against the fake node comes last in C2.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use chain_node::read::{AccountRead, ChainRead, DayRead, KeyRead, Point};
use chain_node::store::index::{Fault, Fix, Index, IndexBlock, IndexTx, Settled, TransferBody, TxOutcome};
use chain_tx::hash::B32;
use chain_tx::ops::code;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use node_api::chain::{
    Amount, ChainApi, ChainApiError, ChainState, Currency, Direction, IncidentKind, ResourceKind, Role, RosterRun,
    TransferState,
};

use crate::awards::{self, settle_start_ms, NextTdh};
use crate::chain::{self, ChainInfo};
use crate::EngineChainApi;

mod evidence;

const NID: B32 = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
/// Genesis day N0, rule version 1's `issuanceStartDay`, and T0.
const N0: u32 = 20_769;
const T0: u64 = N0 as u64 * DAY_MS;
const E: u128 = 1_000_000_000_000_000_000;
/// Slots a day at 30 s.
const SLOTS: u64 = DAY_MS / 30_000;

fn b32(n: u8) -> B32 {
    [n; 32]
}

/// An address account: its first 12 bytes zero.
fn address_account(n: u8) -> B32 {
    let mut a = [0; 32];
    a[12..].fill(n);
    a
}

fn sched() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
}

fn info(state: ChainState) -> ChainInfo {
    ChainInfo {
        state,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: b32(0x77),
        start_day: Some(N0),
        start_ms: Some(u64::from(N0) * 86_400_000 + 39_600_000),
        currency: Currency { symbol: "$fake6529".into(), asset_id: "0x00".into(), decimals: 18, test: true },
        switch: None,
        catch_up: None,
        schedule: Some(Arc::new(sched())),
        sync: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        refetch: None,
        tdh_days: None,
    }
}

fn pubkey(n: u8) -> [u8; 48] {
    let mut k = [0; 48];
    k[44..].copy_from_slice(&[0x9f, 0x3a, 0x2c, n]);
    k
}

fn key(n: u8, own: bool) -> KeyRead {
    KeyRead {
        key_id: b32(n),
        pubkey: pubkey(n),
        own,
        name: own.then(|| "Mac mini".to_string()),
        named: true,
        share: 5_000,
        slice: 10,
        ..KeyRead::default()
    }
}

const ME: u8 = 0xa1;

fn account(day: u32) -> AccountRead {
    AccountRead {
        account: address_account(ME),
        address: Some([ME; 20]),
        spendable: 0,
        vesting: 0,
        keys: vec![key(0x61, true), key(0x62, false)],
        authorized: true,
        day,
        ..AccountRead::default()
    }
}

fn point(height: u64, slot: u64, root: u8) -> Point {
    Point { root: b32(root), slot, height, time_ms: T0 + slot * 30_000 }
}

fn block(root: u8, height: u64, day: u32) -> IndexBlock {
    IndexBlock {
        root: b32(root),
        parent: b32(root.wrapping_sub(1)),
        slot: height,
        height,
        day,
        time_ms: u64::from(day) * DAY_MS,
        proposer_key: b32(0x61),
        proposer_account: address_account(ME),
        txs: Vec::new(),
        settled: Vec::new(),
        fixes: Vec::new(),
        auth: Vec::new(),
        faults: Vec::new(),
        credits: Vec::new(),
        executed: true,
        extra: Default::default(),
    }
}

fn unit(key: u8, cycle: u32, award: u128, released: u128, fees: u128, unvested: u128) -> Settled {
    Settled {
        account: address_account(ME),
        key_id: if key == 0 { [0; 32] } else { b32(key) },
        cycle,
        first: Some(cycle),
        award,
        proposer_issued: award / 2,
        voter_issued: award - award / 2,
        proposer_returned: 0,
        voter_returned: 0,
        released,
        fees,
        forfeited: 0,
        charged: 0,
        unvested,
        claimable_paid: 0,
    }
}

fn transfer(position: u32, from: B32, to: B32, amount: u128, fee: u128, code_: u16) -> IndexTx {
    IndexTx {
        position,
        tx_id: [position as u8 + 0x30; 32],
        op_type: code::BALANCE_TRANSFER,
        principal: [0; 32],
        key_id: from,
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 10 * fee,
        transfer: Some(TransferBody {
            asset_id: Rules::v1(NID).currency_asset,
            amount,
            recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
            recipient: to,
        }),
        result: Some(TxOutcome { code: code_, detail: 0, fee_paid: fee, ru_used: 145_300 }),
    }
}

/// A read whose head is `head`, with `blocks` final and `accounts`.
fn read_of(blocks: Vec<IndexBlock>, accounts: Vec<AccountRead>, head: Point, day: Option<DayRead>) -> ChainRead {
    let mut ix = Index::in_memory();
    let roots: Vec<B32> = blocks.iter().map(|b| b.root).collect();
    let tip = blocks.iter().map(|b| b.height).max().unwrap_or(1);
    for b in blocks {
        ix.kept(b).unwrap();
    }
    ix.finalized(&roots, &[]).unwrap();
    ChainRead {
        head,
        // The read's finalized block: the index's final tip.
        finalized: point(tip, tip, 0xf1),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: point(tip, tip, 0xf1),
        safe_epoch: 0,
        above_final: BTreeSet::new(),
        base_fees: Vec::new(),
        schedule: Arc::new(sched()),
        own: Arc::new(Vec::new()),
        accounts,
        day,
        state_records: 41_200,
        index: Arc::new(RwLock::new(ix)),
        at_ms: head.time_ms,
        days: Default::default(),
    }
}

fn add(a: Amount, b: Amount) -> u128 {
    a.0 + b.0
}

// ------------------------------------------------------------ totals

/// The totals add up both ways whatever the account did: chain-fe's two
/// identities, with a sent transfer's fee, a failed transfer's fee, a
/// received transfer and a payout's credit fee in `fees_paid`.
#[test]
fn the_totals_add_up() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b1 = block(1, 1, N0 + 1);
    let mut u = unit(0x61, N0, 100 * E, 2 * E, 3 * E, 98 * E);
    u.charged = E / 10;
    u.forfeited = 5 * E;
    b1.settled = vec![u, unit(0, N0, 0, E, 0, 0)];
    let mut b2 = block(2, 2, N0 + 1);
    b2.txs = vec![
        transfer(0, me, friend, 2 * E, E / 100, chain_tx::codes::OK),
        transfer(1, friend, me, 7 * E, E / 100, chain_tx::codes::OK),
        transfer(2, me, friend, 50 * E, E / 100, 0x2901),
    ];
    let mut acc = account(N0 + 1);
    acc.spendable = 9 * E;
    acc.vesting = 98 * E;
    let r = read_of(vec![b1, b2], vec![acc], point(2, SLOTS + 2, 2), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let t = &v.totals;
    assert_eq!((t.received.0, t.sent.0), (7 * E, 2 * E), "the failed transfer moved nothing");
    assert_eq!(t.fees_paid.0, 2 * (E / 100) + E / 10, "both sent transfers' fees and the credit fee");
    assert_eq!((t.fees_earned.0, t.forfeited.0), (3 * E, 5 * E));
    assert_eq!(t.earned.0 - v.vesting.0 - t.forfeited.0, t.released.0, "earned - vesting - forfeited = released");
    assert_eq!(
        add(t.released, t.fees_earned) + t.received.0 - t.sent.0 - t.fees_paid.0,
        v.spendable.0,
        "released + fees_earned + received - sent - fees_paid = spendable"
    );
}

/// After a rebuild, rows the rebuild read from bytes alone aren't counted,
/// the ledger says from which day it is whole, and the totals still add
/// up, what came before showing as released.
#[test]
fn a_rebuilt_ledger_says_where_it_starts_and_still_adds_up() {
    let me = address_account(ME);
    let mut b1 = block(1, 1, N0);
    let mut t = transfer(0, me, address_account(0xb1), 4 * E, E, chain_tx::codes::OK);
    t.result = None;
    b1.txs = vec![t];
    b1.executed = false;
    let mut b2 = block(2, 2, N0 + 1);
    b2.txs = vec![transfer(1, address_account(0xb1), me, E, E / 100, chain_tx::codes::OK)];
    let mut acc = account(N0 + 1);
    acc.spendable = 6 * E;
    let r = read_of(vec![b1, b2], vec![acc.clone()], point(2, SLOTS + 1, 2), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.totals_from_day, Some(N0 + 1), "whole from the first executed block's day");
    assert_eq!((v.totals.sent.0, v.totals.received.0, v.totals.fees_paid.0), (0, E, 0));
    assert_eq!(v.totals.released.0 + v.totals.received.0 - v.totals.sent.0 - v.totals.fees_paid.0, v.spendable.0);
    assert_eq!(v.totals.earned.0 - v.vesting.0 - v.totals.forfeited.0, v.totals.released.0);
    let whole = read_of(vec![block(1, 1, N0)], vec![acc], point(1, 1, 1), None);
    assert_eq!(awards::view(&whole, &info(ChainState::Live)).unwrap().totals_from_day, None);
}

// ------------------------------------------------------------ days

/// Settled days come newest first, the account's buckets together, with
/// the blocks it proposed, whether final, and the day that paid them; a
/// day that released nothing and earned no fee has no `paid_day`.
#[test]
fn settled_days_are_listed_newest_first_with_their_payout_day() {
    let mut b1 = block(1, 1, N0 + 1);
    b1.settled = vec![unit(0x61, N0, 10 * E, E, 2, 9 * E), unit(0x62, N0, 6 * E, 0, 0, 6 * E)];
    let mut b2 = block(2, 2, N0 + 2);
    b2.settled = vec![unit(0x61, N0 + 1, 0, 0, 0, 0)];
    let r = read_of(vec![b1, b2], vec![account(N0 + 2)], point(2, 2, 2), None);
    let days = awards::days(&r, &info(ChainState::Live), None, None).unwrap().days;
    assert_eq!(days.iter().map(|d| d.day).collect::<Vec<_>>(), vec![N0 + 1, N0]);
    let d0 = &days[1];
    assert_eq!((d0.award.total.0, d0.vesting_after.0, d0.released.0), (16 * E, 15 * E, E));
    assert_eq!(d0.award.blocks_part.0 + d0.award.votes_part.0, d0.award.total.0);
    assert_eq!((d0.paid_day, d0.settled_height, d0.final_), (Some(N0 + 1), 1, true));
    assert_eq!(d0.date, "2026-11-12");
    assert_eq!(d0.currency, "$fake6529");
    assert_eq!(days[0].paid_day, None, "nothing released and no fee: no payout");
    assert_eq!((days[0].blocks, d0.blocks), (Some(1), Some(0)), "the blocks the account proposed on each day");
}

/// `from` and `to` bound the days; without both, the last 30; at most 64.
#[test]
fn the_days_bounds_pick_the_newest_days_on_their_side() {
    let blocks: Vec<IndexBlock> = (0..70u8)
        .map(|i| {
            let mut b = block(i + 1, u64::from(i) + 1, N0 + u32::from(i) + 1);
            b.settled = vec![unit(0x61, N0 + u32::from(i), E, E, 0, 0)];
            b
        })
        .collect();
    let r = read_of(blocks, vec![account(N0 + 71)], point(70, 70, 70), None);
    let i = info(ChainState::Live);
    let days = |from, to| awards::days(&r, &i, from, to).unwrap().days.iter().map(|d| d.day).collect::<Vec<_>>();
    let all = days(None, None);
    assert_eq!((all.len(), all[0], all[29]), (30, N0 + 69, N0 + 40));
    let from = days(Some(N0 + 3), None);
    assert_eq!((from.len(), from[0], from[63]), (64, N0 + 69, N0 + 6));
    let to = days(None, Some(N0 + 10));
    assert_eq!((to.len(), to[0], to[10]), (11, N0 + 10, N0));
    assert_eq!(days(Some(N0 + 2), Some(N0 + 4)), vec![N0 + 4, N0 + 3, N0 + 2]);
}

// ------------------------------------------------------------ roster

fn run(rosters: &[(u32, bool)], fixes: &[(u32, bool)], today: u32) -> RosterRun {
    let mut blocks = Vec::new();
    for (i, (day, on)) in fixes.iter().enumerate() {
        let mut b = block(i as u8 + 1, i as u64 + 1, day - 1);
        let accounts = if *on { vec![address_account(ME)] } else { vec![address_account(0xee)] };
        b.fixes = vec![Fix { day: *day, roster_root: b32(0x71), accounts }];
        blocks.push(b);
    }
    let mut acc = account(today);
    acc.rosters = rosters.to_vec();
    let r = read_of(blocks, vec![acc], point(1, 1, 1), None);
    awards::view(&r, &info(ChainState::Live)).unwrap().roster
}

/// Whether a vote counted since the account's latest authorization or
/// rejoin, which its own key's rejoin needs (8.1's kind 3), and whether it
/// is on the candidate list: from the head's ValidatorAuth; null with no
/// authorization naming keys.
#[test]
fn the_roster_run_says_whether_a_vote_counted_since_the_account_joined() {
    let run = |authorized: bool, authorized_ms: u64, last_vote_ms: u64, listed: bool| {
        let mut acc = account(N0 + 10);
        (acc.authorized, acc.authorized_ms, acc.last_vote_ms, acc.listed) =
            (authorized, authorized_ms, last_vote_ms, listed);
        let r = read_of(Vec::new(), vec![acc], point(1, 1, 1), None);
        awards::view(&r, &info(ChainState::Live)).unwrap().roster
    };
    let voted = |authorized, authorized_ms, last_vote_ms| {
        run(authorized, authorized_ms, last_vote_ms, false).voted_since_joined
    };
    assert_eq!(voted(true, T0, T0 + 30_000), Some(true));
    assert_eq!(voted(true, T0, T0), Some(false), "a genesis seat that never voted");
    assert_eq!(voted(true, T0 + 90_000, T0 + 30_000), Some(false), "its last vote before its rejoin");
    assert_eq!(voted(false, T0, T0 + 30_000), None, "no authorization naming keys");
    // Just rejoined: on the list, no vote since, waiting for the roster.
    let r = run(true, T0 + 90_000, T0 + 30_000, true);
    assert_eq!((r.listed, r.voted_since_joined), (Some(true), Some(false)));
    assert_eq!(run(true, T0, T0, false).listed, Some(false));
    assert_eq!(run(false, T0, T0, true).listed, None);
}

/// On the roster, the run's first day comes from the state's kept rosters
/// and, before them, the index's fixes; a gap in both leaves it unknown,
/// and a run back to the first day starts on it.
#[test]
fn the_roster_run_starts_where_the_state_and_the_index_say() {
    let r = run(&[(N0 + 8, true), (N0 + 9, true), (N0 + 10, true)], &[(N0 + 6, false), (N0 + 7, true)], N0 + 10);
    assert_eq!((r.on, r.since_day, r.left_day), (true, Some(N0 + 7), None));
    let gap = run(&[(N0 + 9, true), (N0 + 10, true)], &[(N0 + 6, false)], N0 + 10);
    assert_eq!(gap.since_day, None, "day N0 + 8 is in neither");
    let first = run(&[(N0, true), (N0 + 1, true), (N0 + 2, true)], &[], N0 + 2);
    assert_eq!(first.since_day, Some(N0), "on since the chain's first day");
}

/// Off the roster, `left_day` is the first day of the run off; it is null
/// for an account never on one, and when the run's start is unknown.
#[test]
fn left_day_is_the_first_day_off() {
    let r = run(&[(N0 + 8, false), (N0 + 9, false)], &[(N0 + 6, true), (N0 + 7, true)], N0 + 9);
    assert_eq!((r.on, r.since_day, r.left_day), (false, None, Some(N0 + 8)));
    let never = run(&[(N0, false), (N0 + 1, false)], &[], N0 + 1);
    assert_eq!(never.left_day, None, "never on a roster");
    let unknown = run(&[(N0 + 9, false)], &[], N0 + 9);
    assert_eq!(unknown.left_day, None);
}

/// `last_vote_day` is `lastVoteMs` as a day, null while it is still T0,
/// as for an account the anchor applied.
#[test]
fn the_last_vote_day_is_null_until_the_keys_vote() {
    let mut acc = account(N0 + 3);
    acc.last_vote_ms = T0;
    let r = read_of(vec![], vec![acc.clone()], point(1, 1, 1), None);
    assert_eq!(awards::view(&r, &info(ChainState::Live)).unwrap().roster.last_vote_day, None);
    acc.last_vote_ms = T0 + 2 * DAY_MS + 5;
    let r = read_of(vec![], vec![acc], point(1, 1, 1), None);
    assert_eq!(awards::view(&r, &info(ChainState::Live)).unwrap().roster.last_vote_day, Some(N0 + 2));
}

// ------------------------------------------------------------ today

/// Day N's settle starts in the first block of the second epoch of day
/// N + 1 at launch: 00:04 UTC (7.5).
#[test]
fn a_days_settle_starts_at_four_minutes_past_midnight() {
    assert_eq!(settle_start_ms(&sched(), N0), Some(T0 + DAY_MS + 240_000));
    assert_eq!(settle_start_ms(&sched(), N0 + 10), Some(T0 + 11 * DAY_MS + 240_000));
}

/// The chain's schedule to rule version 5 on day `d5`: entry 0 at N0, then
/// rule versions 2, 3 and 4 on the three days before it, as the chain's
/// were.
fn schedule_to_v5(d5: u32) -> Schedule {
    use chain_tx::schedule::rule_entry;
    let mut entries = vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)];
    for (v, day) in [(2, d5 - 3), (3, d5 - 2), (4, d5 - 1), (5, d5)] {
        entries.push(rule_entry(&Schedule::new(entries.clone(), NID), v, Some(day)).unwrap());
    }
    Schedule::new(entries, NID)
}

/// Under rule version 5's award rule a covered day's settle waits for its
/// next TDH day: the block after the one that applies it, and while it is
/// pending, the earliest it can apply (the next day's 00:15 UTC) plus a
/// slot. A day before the rule settles by 7.5 alone, at 00:04. On the
/// changeover day the rule set at its own 00:00 UTC runs the rule: day
/// 20780 is covered, 20779 isn't.
#[test]
fn a_covered_day_settles_after_its_next_tdh_day_applies() {
    let d5 = 20_780;
    let s = schedule_to_v5(d5);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let at = |d: u32, ms: u64| u64::from(d) * DAY_MS + ms;
    let slot = u64::from(s.rules_at(s.slot_at_ms(at(d5 + 1, 0)).unwrap()).unwrap().slot_ms);
    // The day before the changeover: 7.5 alone, whatever the apply.
    let before = settle_start_ms(&s, d5 - 1).unwrap();
    assert_eq!(before, at(d5, 240_000), "00:04");
    let pending = |head_ms| NextTdh::Pending { head_ms };
    assert_eq!(awards::award_settle_ms(&s, d5 - 1, pending(at(d5 - 1, 0))), Some(before));
    assert_eq!(awards::award_settle_ms(&s, d5 - 1, NextTdh::AppliedAt(at(d5, 3_600_000))), Some(before));
    // The changeover day: 7.5 alone would say 00:04; pending, 00:15 and a
    // slot; applied at 00:41, the block after it.
    assert_eq!(settle_start_ms(&s, d5), Some(at(d5 + 1, 240_000)));
    let head = at(d5, 3_600_000);
    assert_eq!(awards::award_settle_ms(&s, d5, pending(head)), Some(at(d5 + 1, 900_000) + slot));
    let applied = NextTdh::AppliedAt(at(d5 + 1, 2_460_000));
    assert_eq!(awards::award_settle_ms(&s, d5, applied), Some(at(d5 + 1, 2_460_000) + slot));
    assert_eq!(awards::award_settle_ms(&s, d5 + 5, pending(head)), Some(at(d5 + 6, 900_000) + slot));
    // Still pending past 00:15, at 00:30: no sooner than the head's next
    // slot, then a slot more; never a time already past.
    let late = at(d5 + 1, 1_800_000);
    assert_eq!(awards::award_settle_ms(&s, d5, pending(late)), Some(late + 2 * slot));
    // Applied with its block unknown: the earliest it could have applied,
    // whatever the head's time, never the head plus slots.
    assert_eq!(awards::award_settle_ms(&s, d5, NextTdh::Applied), Some(at(d5 + 1, 900_000) + slot));
    // Through GET /awards with the head on the changeover day at 01:00:
    // today's settles_at, and the next payout's time for a payout whose
    // last day is that day, both waiting for the next TDH day. Then the
    // payout as the days read says the next TDH day applied (the head left
    // where it is: the read is what's tested); then applied with its block
    // no longer listed, from the finalized state.
    use chain_node::read::days::{AppliedRead, DayRead as ChainDay, DaysRead};
    use chain_node::read::payout::Payout;
    let (first, head) = (s.slot_at_ms(at(d5, 0)).unwrap(), s.slot_at_ms(at(d5, 3_600_000)).unwrap());
    let d = DayRead { day: d5, vote_total: 0, issued: 0, first_slot: first, head_slot: head, finished_day: d5 - 1 };
    let mut acc = account(d5);
    acc.vesting = 5;
    acc.next_payout = Some(Payout { day: d5 + 1, first_day: d5, last_day: d5, expected: true });
    let mut r = read_of(vec![], vec![acc], point(9, head, 3), Some(d));
    r.head.time_ms = s.slot_start_ms(head).unwrap();
    r.schedule = Arc::new(s.clone());
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let pending = at(d5 + 1, 900_000) + slot;
    assert_eq!(v.today.expect("today").settles_at, pending);
    assert_eq!(v.next_payout.expect("a payout").time, pending);
    let applied = ChainDay {
        day: d5 + 1,
        applied: Some(AppliedRead { height: 99, slot: 1, time_ms: at(d5 + 1, 2_460_000) }),
        ..ChainDay::default()
    };
    r.days = Arc::new(DaysRead { days: vec![applied], ..DaysRead::default() });
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.next_payout.expect("a payout").time, at(d5 + 1, 2_460_000) + slot);
    r.days = Arc::new(DaysRead::default());
    r.finalized_tdh_day = d5 + 1;
    r.head.time_ms = at(d5 + 2, 1_800_000);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.next_payout.expect("a payout").time, at(d5 + 1, 900_000) + slot, "not the head plus slots");
}

/// Today's blocks and votes are its keys', votes counted as weight over
/// the slice; the estimate is their share of today's issuance, `T_v`
/// projected from the slots so far, and none of it before the first day.
#[test]
fn today_counts_the_keys_and_estimates_the_award() {
    let mut acc = account(N0);
    acc.keys[0].blocks = 2;
    acc.keys[0].votes = 3;
    acc.keys[0].vote_weight = 30;
    acc.keys[1].votes = 1;
    acc.keys[1].vote_weight = 10;
    // Half the day's slots processed, each slot's committees weighing 40.
    let half = SLOTS / 2;
    let d = DayRead {
        day: N0,
        vote_total: 40 * u128::from(half - 1),
        issued: 0,
        first_slot: 0,
        head_slot: half - 1,
        finished_day: 0,
    };
    let r = read_of(vec![], vec![acc], point(half - 1, half - 1, 3), Some(d));
    let t = awards::view(&r, &info(ChainState::Live)).unwrap().today.expect("today");
    assert_eq!((t.day, t.blocks, t.votes), (N0, 2, 4));
    assert_eq!(t.settles_at, T0 + DAY_MS + 240_000);
    let issued = chain_econ::daily::issuance(N0, N0, 0).unwrap();
    let (d_p, d_v) = chain_econ::daily::halves(issued, 5_000).unwrap();
    let t_v = 40 * u128::from(SLOTS);
    assert_eq!(t.estimate.0, d_p * 2 / u128::from(SLOTS) + d_v * 40 / t_v);
    let before = read_of(vec![], vec![account(N0)], point(0, 0, 3), Some(d));
    assert!(awards::view(&before, &info(ChainState::BeforeStart)).unwrap().today.is_none());
}

// ------------------------------------------------------------ next payout

/// chain-exec's next payout of the account, with the node's date, its
/// settle's start and each bucket's release of its days; null when
/// nothing vests or the account is on neither list.
#[test]
fn the_next_payout_is_the_walk_that_pays_the_pending_day() {
    use chain_node::read::payout::Payout;
    use chain_node::read::BucketRead;
    let mut acc = account(N0 + 1);
    let own = BucketRead { key_id: [0; 32], cycle: N0 - 1, unvested: 91 * E, ..BucketRead::default() };
    let k = BucketRead { key_id: b32(0x61), cycle: N0 - 1, unvested: 182 * E, ..BucketRead::default() };
    acc.buckets = vec![own, k];
    acc.vesting = 273 * E;
    acc.next_payout = Some(Payout { day: N0 + 1, first_day: N0, last_day: N0, expected: false });
    let r = read_of(vec![], vec![acc.clone()], point(1, 1, 1), None);
    let p = awards::view(&r, &info(ChainState::Live)).unwrap().next_payout.expect("a next payout");
    assert_eq!((p.day, p.first_day, p.last_day, p.expected), (N0 + 1, N0, N0, false));
    assert_eq!((p.date.as_str(), p.amount.0), ("2026-11-13", 3 * E));
    assert_eq!(p.time, T0 + DAY_MS + 240_000);
    // Off the roster: the own bucket only (an off-roster account has no
    // SettleAccount, so no key bucket is read), seven days' releases, and
    // the settle start of the last day's walk.
    let mut off = acc.clone();
    off.buckets = vec![acc.buckets[0].clone()];
    off.vesting = 91 * E;
    off.next_payout = Some(Payout { day: N0 + 8, first_day: N0, last_day: N0 + 6, expected: true });
    let r = read_of(vec![], vec![off], point(1, 1, 1), None);
    let p = awards::view(&r, &info(ChainState::Live)).unwrap().next_payout.unwrap();
    let rules = Rules::v1(NID);
    let v = chain_econ::vesting::Vesting::new(rules.vest_divisor, rules.vest_dust).unwrap();
    let (mut u, mut seven) = (91 * E, 0u128);
    for _ in 0..7 {
        let x = v.release(u);
        u -= x;
        seven += x;
    }
    assert_eq!(
        (p.day, p.first_day, p.last_day, p.expected, p.date.as_str(), p.amount.0),
        (N0 + 8, N0, N0 + 6, true, "2026-11-20", seven)
    );
    assert_eq!(p.time, T0 + 7 * DAY_MS + 240_000, "the settle start of the last day's walk");
    let mut none = acc.clone();
    none.vesting = 0;
    let r = read_of(vec![], vec![none], point(1, 1, 1), None);
    assert!(awards::view(&r, &info(ChainState::Live)).unwrap().next_payout.is_none(), "nothing vesting");
    let mut off_lists = acc;
    off_lists.next_payout = None;
    let r = read_of(vec![], vec![off_lists], point(1, 1, 1), None);
    assert!(awards::view(&r, &info(ChainState::Live)).unwrap().next_payout.is_none(), "on neither list");
}

/// Under vestRule 1 the view gives no projection, and its JSON has no
/// such key: the answer is byte for byte what it was before vestRule 2.
#[test]
fn under_vest_rule_1_there_is_no_projection() {
    use chain_node::read::payout::Payout;
    use chain_node::read::BucketRead;
    let mut acc = account(N0 + 1);
    acc.buckets = vec![BucketRead { cycle: N0, unvested: 91 * E, ..BucketRead::default() }];
    acc.vesting = 91 * E;
    acc.next_payout = Some(Payout { day: N0 + 2, first_day: N0 + 1, last_day: N0 + 1, expected: false });
    let r = read_of(vec![], vec![acc], point(1, SLOTS + 1, 1), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!((v.projection.as_ref(), v.next_payout.as_ref().map(|p| p.amount)), (None, Some(Amount(E))));
    assert!(serde_json::to_value(&v).unwrap().get("projection").is_none());
}

/// Rule version 1 from N0, rule version 2 from `a - 1`, and rule version
/// 3 from `a`, vestRule 2 with it (`RULE_V3_ENTRY`).
fn linear_sched(a: u32) -> Schedule {
    use chain_tx::schedule::rule_entry;
    let e0 = Entry::new(1, Rules::v1(NID).params(), 0, T0);
    let e2 = rule_entry(&Schedule::new(vec![e0.clone()], NID), 2, Some(a - 1)).unwrap();
    let e3 = rule_entry(&Schedule::new(vec![e0.clone(), e2.clone()], NID), 3, Some(a)).unwrap();
    Schedule::new(vec![e0, e2, e3], NID)
}

/// Under vestRule 2 the next payout is what the buckets' VestEntries
/// release on its day: the own bucket's part of an award from yesterday,
/// and all that is left of a key bucket's entry whose 90th day it is. The
/// projection starts on the head's day and ends on the newest entry's day
/// plus 90, with all that vests; for a test currency it stops at the last
/// release paid before the switch.
#[test]
fn under_vest_rule_2_the_payout_and_the_projection_come_from_the_entries() {
    use chain_econ::linear::Linear;
    use chain_node::read::payout::Payout;
    use chain_node::read::BucketRead;
    use node_api::chain::Switch;
    let (a, t) = (N0 + 10, N0 + 130);
    let l = Linear::V3;
    let mut acc = account(t);
    // Own: 90 entered yesterday. Key: 900 entered 90 days ago, 89 parts
    // of 10 released, 10 left for today, its last day.
    let own =
        BucketRead { cycle: t - 1, unvested: 90 * E, entries: vec![l.entry_of(t - 1, 90 * E)], ..Default::default() };
    let old = chain_econ::linear::VestEntry { left: 10 * E, ..l.entry_of(t - 90, 900 * E) };
    let key =
        BucketRead { key_id: b32(0x61), cycle: t - 1, unvested: 10 * E, entries: vec![old], ..Default::default() };
    acc.buckets = vec![own, key];
    acc.vesting = 100 * E;
    acc.next_payout = Some(Payout { day: t + 1, first_day: t, last_day: t, expected: false });
    let head = point(1, u64::from(t - N0) * SLOTS + 100, 1);
    let mut r = read_of(vec![], vec![acc], head, None);
    r.schedule = Arc::new(linear_sched(a));
    assert!(r.schedule.rules_at(head.slot).unwrap().is_linear());
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let p = v.next_payout.expect("a next payout");
    assert_eq!((p.day, p.first_day, p.last_day, p.amount), (t + 1, t, t, Amount(11 * E)));
    let proj = v.projection.expect("a projection under vestRule 2");
    assert_eq!(proj.from_day, t);
    let want: Vec<Amount> = (0..90).map(|i| Amount(if i == 89 { 100 * E } else { (11 + i) * E })).collect();
    assert_eq!(proj.released, want, "the own entry's last day is t + 89, all of it released");
    // A test currency's balances go at the switch: the last release paid
    // before it is of the day two days before.
    let mut test = info(ChainState::Live);
    test.switch = Some(Switch { day: t + 10, date: "2027-04-02".into(), to_symbol: "$6529".into() });
    let cut = awards::view(&r, &test).unwrap().projection.unwrap();
    assert_eq!(cut.released, want[..9].to_vec(), "through t + 8, paid the morning of t + 9");
    test.switch = Some(Switch { day: t + 1, date: "2027-03-24".into(), to_symbol: "$6529".into() });
    assert_eq!(awards::view(&r, &test).unwrap().projection.unwrap().released, vec![], "the switch tomorrow");
    // After the switch the currency is no test one: no cut.
    test.currency.test = false;
    assert_eq!(awards::view(&r, &test).unwrap().projection.unwrap().released.len(), 90);
}

/// At the last slot before day A, GET /chain gives the head's child's
/// rules, vestRule 2 already, and the awards answer takes the same, so the
/// page never shows an older node's fallback. Day A - 1's payout is still
/// rule version 1's share; from A the rest is released as one entry at A -
/// 1, all of it on A + 89.
#[test]
fn at_the_last_slot_before_a_the_awards_take_vest_rule_2_as_get_chain_does() {
    use chain_node::read::payout::Payout;
    use chain_node::read::BucketRead;
    let a = N0 + 10;
    let u = 9_100 * E;
    let mut acc = account(a - 1);
    acc.buckets = vec![BucketRead { cycle: a - 2, unvested: u, ..Default::default() }];
    acc.vesting = u;
    acc.next_payout = Some(Payout { day: a, first_day: a - 1, last_day: a - 1, expected: false });
    let head = point(1, u64::from(a - N0) * SLOTS - 1, 1);
    let mut r = read_of(vec![], vec![acc], head, None);
    r.schedule = Arc::new(linear_sched(a));
    assert!(!r.schedule.rules_at(head.slot).unwrap().is_linear(), "the head's own rules keep vestRule 1");
    assert_eq!(chain::view(&info(ChainState::Live), Some(&r)).rules.vest_rule, 2);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let share = u.div_ceil(91);
    assert_eq!(v.next_payout.unwrap().amount, Amount(share), "day A - 1's: 1/91, rounded up");
    let p = v.projection.expect("vestRule 2, as GET /chain says");
    assert_eq!((p.from_day, p.released[0], p.released[1]), (a - 1, Amount(share), Amount(share + (u - share) / 90)));
    assert_eq!((p.released.len(), p.released.last()), (91, Some(&Amount(u))), "A - 1, then A to A + 89");
}

// ------------------------------------------------------------ keys

/// Each named key's share is its part of the latest settled day's award,
/// by largest remainders so the parts add up to 1; before any day, its
/// share of the account's weight. A dropped key isn't listed.
#[test]
fn keys_show_their_part_of_the_latest_award() {
    let mut b1 = block(1, 1, N0 + 1);
    b1.settled = vec![unit(0x61, N0, 2 * E, 0, 0, 0), unit(0x62, N0, E, 0, 0, 0), unit(0, N0, 0, 0, 0, 0)];
    let mut acc = account(N0 + 1);
    let mut dropped = key(0x63, false);
    dropped.named = false;
    acc.keys.push(dropped);
    let r = read_of(vec![b1], vec![acc.clone()], point(1, 1, 1), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let shares: Vec<(String, String)> = v.keys.iter().map(|k| (k.code.clone(), k.share.clone())).collect();
    assert_eq!(shares, vec![("9f3a2c61".into(), "0.6667".into()), ("9f3a2c62".into(), "0.3333".into())]);
    assert_eq!(v.keys[0].name.as_deref(), Some("Mac mini"));
    assert_eq!(v.keys[1].name, None, "a key on another computer");
    assert_eq!(v.role, Role::Signer);
    let r = read_of(vec![], vec![acc], point(1, 1, 1), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.keys.iter().map(|k| k.share.as_str()).collect::<Vec<_>>(), vec!["0.5000", "0.5000"]);
}

/// With none of this computer's keys named for it, the computer watches.
#[test]
fn a_computer_whose_keys_arent_named_watches() {
    let mut acc = account(N0);
    acc.keys[0].named = false;
    let r = read_of(vec![], vec![acc], point(1, 1, 1), None);
    assert_eq!(awards::view(&r, &info(ChainState::Live)).unwrap().role, Role::Watcher);
}

// ------------------------------------------------------------ incident

/// The latest fault proven against the account's keys is its incident,
/// with the day state's Incident gives; none without one.
#[test]
fn the_latest_fault_is_the_incident() {
    let mut b1 = block(1, 4580, N0 + 3);
    b1.faults = vec![Fault { position: 0, key_id: b32(0x61), kind: Fault::SURROUND_VOTE, accounts: vec![] }];
    let mut b2 = block(2, 4590, N0 + 4);
    b2.faults =
        vec![Fault { position: 0, key_id: b32(0x62), kind: Fault::DOUBLE_VOTE, accounts: vec![address_account(ME)] }];
    let mut acc = account(N0 + 5);
    acc.incident_day = N0 + 4;
    let r = read_of(vec![b1, b2], vec![acc], point(1, 1, 1), None);
    let inc = awards::view(&r, &info(ChainState::Live)).unwrap().incident.expect("an incident");
    assert_eq!((inc.day, inc.kind, inc.evidence_height), (N0 + 4, IncidentKind::DoubleVote, 4590));
    assert_eq!((inc.date.as_str(), inc.key.as_str()), ("2026-11-16", "9f3a2c62"));
    let r = read_of(vec![], vec![account(N0)], point(1, 1, 1), None);
    assert!(awards::view(&r, &info(ChainState::Live)).unwrap().incident.is_none());
}

// ------------------------------------------------------------ chain

/// Before the engine's first read, `GET /chain` gives the genesis's rule
/// figures at the floors, and no head, finalized block or record count;
/// with no network announced and no genesis, those fields are null.
#[test]
fn the_chain_view_before_a_read_gives_the_genesis_figures() {
    let v = chain::view(&info(ChainState::BeforeStart), None);
    assert_eq!((v.rule_version, v.slot_ms, v.epoch_slots, v.final_after_ms), (1, 30_000, 8, 600_000));
    // What hiding which blocks are this computer's costs at home over Tor
    // (W10), from blockMaxHomeBytes and the slot: about 100 MB a day.
    assert_eq!(v.hide_block_turns_upload, 100_661_760);
    assert_eq!((v.rules.vest_divisor, v.rules.vest_dust.0), (91, E));
    assert_eq!((v.fees.transfer_max_work, v.fees.transfer_estimate.0), (185_300, 287_200_000_000_000_000));
    assert_eq!(v.fees.transfer_most.0, 790_200_000_000_000_000);
    assert_eq!(v.fees.base.iter().map(|b| b.kind).collect::<Vec<_>>(), vec![ResourceKind::Bytes, ResourceKind::Ru]);
    assert_eq!((v.start_day, v.start_date.as_deref()), (Some(N0), Some("2026-11-12")));
    assert!(v.head.is_none() && v.finalized.is_none() && v.state_records.is_none());
    let mut none = info(ChainState::Off);
    none.network_id = None;
    none.start_day = None;
    none.schedule = None;
    let v = chain::view(&none, None);
    assert_eq!((v.network_id, v.start_day, v.start_date, v.rule_version), (None, None, None, 0));
}

/// With a read, the head, the finalized checkpoint once one is past the
/// anchor, the record count and the read's base fees.
#[test]
fn the_chain_view_with_a_read_shows_the_head() {
    let mut r = read_of(vec![], vec![], point(40, 41, 0xaa), None);
    r.base_fees = vec![(1, 2 * 160_000_000_000_000), (2, 2 * 1_600_000_000_000)];
    r.finalized_epoch = 3;
    let v = chain::view(&info(ChainState::Live), Some(&r));
    let head = v.head.expect("a head");
    assert_eq!((head.height, head.slot, head.time), (40, 41, T0 + 41 * 30_000));
    assert_eq!(v.finalized.expect("a checkpoint").epoch, 3);
    assert_eq!(v.state_records, Some(41_200));
    assert_eq!(v.fees.transfer_estimate.0, 2 * 287_200_000_000_000_000);
    // The safe block (rc.26): the read's, with its checkpoint's epoch, and
    // safe an epoch, 4 minutes, before final.
    assert_eq!((v.final_after_ms, v.safe_after_ms), (600_000, 360_000));
    r.safe = point(36, 37, 0x5a);
    r.safe_epoch = 4;
    let s = chain::view(&info(ChainState::Live), Some(&r)).safe.expect("a safe block");
    assert_eq!(
        (s.height, s.slot, s.time, s.root, s.epoch),
        (36, 37, T0 + 37 * 30_000, node_api::hex::h32(&b32(0x5a)), 4)
    );
    assert!(chain::view(&info(ChainState::BeforeStart), Some(&r)).safe.is_none(), "nothing before the start");
    r.finalized = point(0, 0, 0xf0);
    r.safe = r.finalized;
    let v = chain::view(&info(ChainState::Live), Some(&r));
    assert!(v.finalized.is_none(), "only the anchor is final");
    assert!(v.safe.is_none(), "nor is any block safe past it");
}

/// Every route that needs the driver's read, with none published yet, as
/// the node is in `info`: the read routes' answers, then a draft's and a
/// submit's.
fn no_read_answers(info: ChainInfo) -> [Result<(), ChainApiError>; 7] {
    let api = EngineChainApi::new(Arc::new(|| None), Arc::new(move || info.clone()));
    let id = node_api::hex::h32(&b32(0x77));
    let draft =
        api.draft_transfer(node_api::chain::TransferDraftRequest::new(node_api::hex::h(&[0x91; 20]), Amount(E)));
    let submit = api.submit_transfer(node_api::chain::SignedDraft {
        draft_id: "d-x".into(),
        signature: format!("0x{}", "11".repeat(65)),
        proof: None,
    });
    [
        api.awards().map(|_| ()),
        api.award_days(None, None).map(|_| ()),
        api.transfers(None, 20).map(|_| ()),
        api.transfer(&id).map(|_| ()),
        api.address(&node_api::hex::h(&[0x91; 20])).map(|_| ()),
        draft.map(|_| ()),
        submit.map(|_| ()),
    ]
}

/// With no read yet, a node with no chain answers 404 and shows its empty
/// state: no genesis in this release (no network: a draft or a submit is
/// not_open first), or the chain turned off in config.toml. One whose chain
/// is opening (a start's replay, after an update too), waiting for T0, or
/// running before its first pass answers 503, so the page retries and
/// never tells a seated holder it has no account. The old answer, 404 in
/// every case, fails each of those. `/chain` answers throughout.
#[test]
fn with_no_read_only_a_node_with_no_chain_is_not_found() {
    use node_api::chain::ChainReason;
    let (nf, un) = (Err(ChainApiError::NotFound), Err(ChainApiError::Unavailable));
    let not_open = |r: &Result<(), ChainApiError>| matches!(r, Err(ChainApiError::Refused(x)) if x.code == "not_open");
    // No genesis in this release: before the start, with no network.
    let none = ChainInfo { network_id: None, schedule: None, start_day: None, ..info(ChainState::BeforeStart) };
    let a = no_read_answers(none);
    assert_eq!(a[..5], [nf.clone(), nf.clone(), nf.clone(), nf.clone(), nf.clone()], "no chain");
    assert!(not_open(&a[5]) && not_open(&a[6]), "no network: not_open");
    // Turned off in config.toml.
    let config = ChainInfo { reason: Some(ChainReason::Config), ..info(ChainState::Off) };
    assert_eq!(no_read_answers(config)[..5], [nf.clone(), nf.clone(), nf.clone(), nf.clone(), nf.clone()], "off");
    // Opening: the node reads it as catching up. Every route waits.
    assert_eq!(
        no_read_answers(info(ChainState::CatchingUp)),
        [un.clone(), un.clone(), un.clone(), un.clone(), un.clone(), un.clone(), un.clone()]
    );
    // Waiting for T0: the reads wait; the chain takes no transfer yet.
    let t0 = no_read_answers(info(ChainState::BeforeStart));
    assert_eq!(t0[..5], [un.clone(), un.clone(), un.clone(), un.clone(), un.clone()], "before T0");
    assert!(matches!(t0[5], Err(ChainApiError::BadRequest(_))), "no transfers before the start");
    // Running before its first pass, live or with no peer.
    for state in [ChainState::Live, ChainState::NoPeers] {
        assert_eq!(
            no_read_answers(info(state)),
            [un.clone(), un.clone(), un.clone(), un.clone(), un.clone(), un.clone(), un.clone()],
            "{state:?}"
        );
    }
    // A chain stopped after an error, its state unknown here: the reads
    // wait too.
    let error = ChainInfo { reason: Some(ChainReason::Error), ..info(ChainState::Off) };
    assert_eq!(no_read_answers(error)[..5], [un.clone(), un.clone(), un.clone(), un.clone(), un.clone()], "error");
    // /chain answers with or without a read.
    let api = EngineChainApi::new(Arc::new(|| None), Arc::new(|| info(ChainState::CatchingUp)));
    assert_eq!(api.chain().state, ChainState::CatchingUp);
}

/// Running, with a read: the account's awards answer; a read that holds
/// no own account is 404, the page's "no account".
#[test]
fn running_with_a_read_answers_and_no_own_account_is_not_found() {
    let r = read_of(vec![], vec![account(N0)], point(1, 1, 1), None);
    let with = Arc::new(r.clone());
    let api = EngineChainApi::new(Arc::new(move || Some(with.clone())), Arc::new(|| info(ChainState::Live)));
    assert!(api.awards().is_ok() && api.award_days(None, None).is_ok() && api.transfers(None, 20).is_ok());
    let mut none = r;
    none.accounts = Vec::new();
    let none = Arc::new(none);
    let api = EngineChainApi::new(Arc::new(move || Some(none.clone())), Arc::new(|| info(ChainState::Live)));
    assert_eq!(api.awards(), Err(ChainApiError::NotFound));
    assert_eq!(api.award_days(None, None).map(|_| ()), Err(ChainApiError::NotFound));
    assert_eq!(api.transfers(None, 20).map(|_| ()), Err(ChainApiError::NotFound));
}

// ------------------------------------------------------------ ask

#[test]
fn finalized_record_is_opt_in_and_reads_only_a_live_driver() {
    use ChainApiError::{NotFound, Unavailable};
    let r = Arc::new(read_of(vec![], vec![], point(1, 1, 1), None));
    let api = |state| {
        let read = r.clone();
        EngineChainApi::new(Arc::new(move || Some(read.clone())), Arc::new(move || info(state)))
    };
    let never: crate::FinalizedFn = Arc::new(|_| panic!("driver should not be asked"));
    assert_eq!(api(ChainState::Live).finalized_record(), Err(NotFound));
    let starting = EngineChainApi::new(Arc::new(|| None), Arc::new(|| info(ChainState::Live)));
    assert_eq!(starting.with_finalized_record(never.clone()).finalized_record(), Err(Unavailable));
    for state in [
        ChainState::BeforeStart,
        ChainState::CatchingUp,
        ChainState::NoPeers,
        ChainState::Stalled,
        ChainState::Stopped,
        ChainState::Off,
    ] {
        assert_eq!(api(state).with_finalized_record(never.clone()).finalized_record(), Err(Unavailable));
    }
    let live = || api(ChainState::Live);
    let off = live().with_finalized_record(Arc::new(|_| false));
    assert_eq!(off.finalized_record(), Err(Unavailable));
    let missing = live().with_finalized_record(Arc::new(|reply| {
        reply(None);
        true
    }));
    assert_eq!(missing.finalized_record(), Err(Unavailable));
    let fresh = live().with_finalized_record(Arc::new(|reply| {
        reply(Some(vec![0, 0xab, 0xff]));
        true
    }));
    assert_eq!(fresh.finalized_record(), Ok("0x00abff".to_string()));
    assert_eq!(fresh.clone().finalized_record(), Err(Unavailable), "clones share the rate limit");

    let state = Arc::new(RwLock::new(ChainState::Live));
    let before = state.clone();
    let lagging =
        EngineChainApi::new(Arc::new(move || Some(r.clone())), Arc::new(move || info(*before.read().unwrap())))
            .with_finalized_record(Arc::new(move |reply| {
                *state.write().unwrap() = ChainState::CatchingUp;
                reply(Some(vec![1]));
                true
            }));
    assert_eq!(lagging.finalized_record(), Err(Unavailable), "state changed during the read");
}

#[test]
fn evidence_blocks_share_the_record_gate_and_reject_a_moving_head() {
    use chain_block::finalized::Record;
    use chain_block::testing::{Body, Chain, NID};
    use chain_node::read::evidence::Page;
    use chain_tx::hash::hex;
    use node_api::chain::EvidenceRange;
    use ChainApiError::{NotFound, Unavailable};

    let mut c = Chain::logs();
    let block = c.build(3, Body::default());
    let fields = c.apply(&block).commitment;
    let r = Record {
        epoch: 2,
        root: c.root,
        time_ms: fields.native_time,
        header: block.block.header.clone(),
        commitment: fields,
    };
    let at = Point { height: c.height, slot: c.slot, root: c.root, time_ms: r.time_ms };
    let range = EvidenceRange::parse(&at.height.to_string(), "1").unwrap();
    let make = |drift: bool| {
        let head = Arc::new(RwLock::new(at));
        let snapshot = head.clone();
        let read = move || {
            let mut read = read_of(vec![], vec![], *snapshot.read().unwrap(), None);
            read.finalized = at;
            Some(Arc::new(read))
        };
        let status = || ChainInfo { network_id: Some(NID), ..info(ChainState::Live) };
        let record = r.encode();
        let bytes = block.block.encode();
        EngineChainApi::new(Arc::new(read), Arc::new(status)).with_evidence(Arc::new(move |_, from, limit, reply| {
            assert_eq!((from, limit), (at.height, 1));
            if drift {
                head.write().unwrap().root[0] ^= 1;
            }
            reply(Some(Page {
                record: record.clone(),
                blocks: vec![bytes.clone()],
                tip_height: at.height,
                tip_root: at.root,
            }));
            true
        }))
    };
    let never: crate::FinalizedFn = Arc::new(|_| panic!("must share cooldown"));
    assert_eq!(make(false).evidence_blocks(range), Err(NotFound));
    let live = make(false).with_finalized_record(never.clone());
    let page = live.evidence_blocks(range).unwrap();
    assert_eq!(page.blocks, [hex(&block.block.encode())]);
    assert_eq!(page.record, hex(&r.encode()));
    assert_eq!(live.clone().finalized_record(), Err(Unavailable));
    assert_eq!(make(true).with_finalized_record(never).evidence_blocks(range), Err(Unavailable));
}

#[test]
fn finalized_proofs_open_one_snapshot_and_never_fall_back_to_head() {
    use crate::api_mode::{Binding, Hub, Point, Side, Views};
    use chain_block::finalized::Record;
    use chain_block::testing::{Body, Chain, N0, NID};
    use chain_state::{keys, State};
    use chain_tx::hash::{hex, unhex};
    use node_api::chain::FinalizedKeys;
    use std::sync::atomic::{AtomicBool, Ordering};

    let mut c = Chain::logs();
    let block = c.build(3, Body::default());
    let fields = c.apply(&block).commitment;
    let r =
        Record { epoch: 2, root: c.root, time_ms: fields.native_time, header: block.block.header, commitment: fields };
    let at = Point { height: c.height, slot: c.slot, root: c.root, time_ms: r.time_ms };
    let side = || Side { at, state: c.state.fork(), binding: None };
    let views = || Views {
        head: side(),
        finalized: side(),
        above: Vec::new(),
        schedule: Arc::new(c.sched.clone()),
        network_id: NID,
        made_ms: r.time_ms,
    };
    let hub = Hub::local();
    let current = || {
        let hub = hub.clone();
        Arc::new(move || Some(hub.clone())) as crate::HubFn
    };
    let api = |get_hub| {
        let snapshot = Arc::new(read_of(vec![], vec![], point(1, 1, 1), None));
        let bytes = r.encode();
        let status = || ChainInfo { network_id: Some(NID), ..info(ChainState::Live) };
        EngineChainApi::new(Arc::new(move || Some(snapshot.clone())), Arc::new(status))
            .with_identity(get_hub)
            .with_finalized_record(Arc::new(move |reply| {
                reply(Some(bytes.clone()));
                true
            }))
    };
    let present = keys::roster(N0);
    let absent = keys::principal(&[99; 32]);
    let requested = FinalizedKeys::parse([hex(&present).as_str(), hex(&absent).as_str()]).unwrap();
    let call = || api(current()).finalized_proofs(&requested);
    let unavailable = Err(ChainApiError::Unavailable);
    assert_eq!(call(), unavailable);

    // No cached binding immediately after a restart. The durable header
    // still binds the finalized state to the correct block.
    hub.set_views(views());
    let answer = call().unwrap();
    assert_eq!(answer.record, hex(&r.encode()));
    assert_eq!(answer.proofs.len(), 2);
    for (p, k, member) in [(&answer.proofs[0], &present, true), (&answer.proofs[1], &absent, false)] {
        assert_eq!(p.key, hex(k));
        assert_eq!(p.member, member);
        assert_eq!(r.membership(k, &unhex(&p.state_proof).unwrap()), Some(member));
    }
    let mut v = views();
    v.finalized.binding =
        Some(Binding { header_version: 1, header_fields_hash: r.header.fields_hash(), fields: r.commitment.clone() });
    // The API-mode route's StateProof bytes are interchangeable with
    // those obtained locally, including a proof of absence.
    for p in &answer.proofs {
        let existing = crate::api_mode::reads::proof(&v.finalized, &unhex(&p.key).unwrap()).unwrap();
        assert_eq!(existing["stateProof"], p.state_proof);
        assert_eq!(existing["member"], p.member);
        assert_eq!(existing["stateProofBlockRoot"], hex(&r.root));
    }
    hub.set_views(v);
    assert_eq!(call().unwrap(), answer);
    for mismatch in 0..5 {
        let mut v = views();
        match mismatch {
            0 => v.network_id[0] ^= 1,
            1 => v.finalized.at.height += 1,
            2 => v.finalized.at.root[0] ^= 1,
            3 => v.finalized.state = State::new(),
            _ => {
                v.finalized.binding =
                    Some(Binding { header_version: 1, header_fields_hash: [0; 32], fields: r.commitment.clone() })
            }
        }
        hub.set_views(v);
        assert_eq!(call(), unavailable);
    }
    let later = Hub::local();
    let mut v = views();
    v.finalized.at.height += 1;
    later.set_views(v);
    hub.set_views(views());
    let first = AtomicBool::new(true);
    let moved =
        api(Arc::new(move || Some(if first.swap(false, Ordering::SeqCst) { hub.clone() } else { later.clone() })));
    assert_eq!(moved.finalized_proofs(&requested), unavailable);
}

#[test]
fn finalized_record_timeout_cannot_fill_the_inbox_or_supply_a_later_read() {
    let r = Arc::new(read_of(vec![], vec![], point(1, 1, 1), None));
    let (tx, rx) = std::sync::mpsc::channel();
    let mut api = EngineChainApi::new(Arc::new(move || Some(r.clone())), Arc::new(|| info(ChainState::Live)))
        .with_finalized_record(Arc::new(move |reply| tx.send(reply).is_ok()));
    api.wait = std::time::Duration::ZERO;
    assert_eq!(api.finalized_record(), Err(ChainApiError::Unavailable));
    let late = rx.try_recv().unwrap();
    let clear_limit = || api.record.as_ref().unwrap().1.lock().unwrap().last = None;
    clear_limit();
    assert_eq!(api.finalized_record(), Err(ChainApiError::Unavailable));
    assert!(rx.try_recv().is_err(), "no second command while the first is pending");
    late(Some(vec![1]));
    assert_eq!(api.finalized_record(), Err(ChainApiError::Unavailable));
    assert!(rx.try_recv().is_ok(), "a new read asks again after the late reply");
}

/// A query runs where the driver runs it and gives its answer; with no
/// driver, a refusing inbox or a query never run, the route says 503.
#[test]
fn a_query_answers_from_the_drivers_reading() {
    use chain_node::read::ports::Reading;
    use chain_node::read::RosterRead;
    use chain_state::State;

    struct NoLists;
    impl RosterRead for NoLists {
        fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
            None
        }
    }
    let info_fn: crate::InfoFn = Arc::new(|| info(ChainState::Live));
    let no_read: crate::ReadFn = Arc::new(|| None);
    let mut head = State::new();
    chain_exec::money::credit(
        &mut head,
        chain_state::keys::HolderKind::Address,
        &address_account(ME),
        &chain_tx::ids::asset_fake6529(),
        7,
    )
    .unwrap();
    let head = Arc::new(head);
    let finalized = Arc::new(State::new());
    let s = Arc::new(sched());
    let driver: crate::AskFn = Arc::new(move |q| {
        let r = Reading {
            head: &*head,
            head_root: b32(1),
            finalized: &*finalized,
            finalized_root: b32(0),
            schedule: &s,
            rosters: &NoLists,
            blocks: &chain_node::read::NoBlocks,
            tdh: None,
        };
        q(&r);
        true
    });
    let api = EngineChainApi::new(no_read.clone(), info_fn.clone()).with_ask(driver);
    let me = address_account(ME);
    let got = api.ask(move |r| {
        let at = |v: &dyn chain_state::state::StateView| {
            chain_exec::money::balance(v, chain_state::keys::HolderKind::Address, &me, &chain_tx::ids::asset_fake6529())
                .unwrap()
        };
        (at(r.head), at(r.finalized), r.head_root)
    });
    assert_eq!(got, Ok((7, 0, b32(1))));
    let none = EngineChainApi::new(no_read.clone(), info_fn.clone());
    assert_eq!(none.ask(|_| 1), Err(ChainApiError::Unavailable), "no driver");
    let full = EngineChainApi::new(no_read.clone(), info_fn.clone()).with_ask(Arc::new(|_| false));
    assert_eq!(full.ask(|_| 1), Err(ChainApiError::Unavailable), "the inbox refused it");
    let mut lost = EngineChainApi::new(no_read, info_fn).with_ask(Arc::new(|q| {
        drop(q);
        true
    }));
    lost.wait = std::time::Duration::from_millis(10);
    assert_eq!(lost.ask(|_| 1), Err(ChainApiError::Unavailable), "never run");
}

// ------------------------------------------------------------ a rebuilt ledger

/// Four blocks over two days: settle units, a sent, a received and a
/// failed transfer on each day. With `rebuilt`, the first day's two
/// blocks are as a rebuild reads them: bytes alone, no results or units.
fn two_days(rebuilt: bool) -> Vec<IndexBlock> {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut out = Vec::new();
    for (i, day) in [(0u8, N0), (1, N0), (2, N0 + 1), (3, N0 + 1)] {
        let mut b = block(i + 1, u64::from(i) + 1, day);
        let mut u = unit(0x61, day - 1, 40 * E, 2 * E, E / 10, 38 * E);
        u.forfeited = E / 2;
        u.charged = E / 100;
        b.settled = vec![u];
        b.txs = vec![
            transfer(u32::from(i) * 3, me, friend, 3 * E, E / 100, chain_tx::codes::OK),
            transfer(u32::from(i) * 3 + 1, friend, me, 5 * E, E / 100, chain_tx::codes::OK),
            transfer(u32::from(i) * 3 + 2, me, friend, 50 * E, E / 100, 0x2901),
        ];
        if rebuilt && i < 2 {
            b.settled.clear();
            b.txs.iter_mut().for_each(|t| t.result = None);
            b.executed = false;
        }
        out.push(b);
    }
    out
}

/// The reviewer's case: a rebuild changes no total over the days the
/// ledger marks whole. The rebuilt ledger's counted figures are exactly
/// the executed ledger's over those days, its failed transfer moves
/// nothing, and both ledgers' totals add up.
#[test]
fn a_rebuilt_ledgers_totals_are_the_executed_ones_over_its_whole_days() {
    let mut acc = account(N0 + 1);
    acc.spendable = 100 * E;
    acc.vesting = 76 * E;
    let full = read_of(two_days(false), vec![acc.clone()], point(4, SLOTS + 4, 4), None);
    let full = awards::view(&full, &info(ChainState::Live)).unwrap();
    let part = read_of(two_days(true), vec![acc.clone()], point(4, SLOTS + 4, 4), None);
    let part = awards::view(&part, &info(ChainState::Live)).unwrap();
    // The executed ledger over day N0 + 1 alone, its blocks 3 and 4.
    let day2 = read_of(two_days(false).split_off(2), vec![acc], point(4, SLOTS + 4, 4), None);
    let day2 = awards::view(&day2, &info(ChainState::Live)).unwrap();
    assert_eq!((full.totals_from_day, part.totals_from_day), (None, Some(N0 + 1)));
    let counted = |t: &node_api::chain::Totals| (t.fees_earned.0, t.forfeited.0, t.received.0, t.sent.0, t.fees_paid.0);
    assert_eq!(counted(&full.totals), (4 * E / 10, 2 * E, 20 * E, 12 * E, 8 * (E / 100) + 4 * (E / 100)));
    assert_eq!(counted(&part.totals), counted(&day2.totals), "the executed figures over the whole days");
    assert_eq!(part.totals.sent.0, 6 * E, "the failed 50 never counts as sent");
    for v in [&full, &part] {
        let t = &v.totals;
        assert_eq!(t.earned.0 - v.vesting.0 - t.forfeited.0, t.released.0);
        assert_eq!(t.released.0 + t.fees_earned.0 + t.received.0 - t.sent.0 - t.fees_paid.0, v.spendable.0);
    }
}

/// A day whose release was 0 but whose fees weren't was paid all the
/// same; a day settled in a block not yet final isn't final.
#[test]
fn a_day_of_fees_alone_is_paid_and_a_pending_day_isnt_final() {
    let mut b1 = block(1, 1, N0 + 1);
    b1.settled = vec![unit(0x61, N0, 0, 0, 3, 0)];
    let mut b2 = block(2, 2, N0 + 2);
    b2.settled = vec![unit(0x61, N0 + 1, E, E, 0, 0)];
    let mut r = read_of(vec![b1], vec![account(N0 + 2)], point(2, 2, 2), None);
    {
        let mut ix = r.index.write().unwrap();
        ix.kept(b2).unwrap();
    }
    r.above_final.insert(b32(2));
    let days = awards::days(&r, &info(ChainState::Live), None, None).unwrap().days;
    assert_eq!(days.iter().map(|d| (d.day, d.final_)).collect::<Vec<_>>(), vec![(N0 + 1, false), (N0, true)]);
    assert_eq!(days[1].paid_day, Some(N0 + 1), "its fees were paid");
}

/// With two accounts, the one this computer signs for is shown, and one
/// the state couldn't be read for says so rather than show another.
#[test]
fn the_account_shown_is_the_one_this_computer_signs_for() {
    let mut watched = account(N0);
    watched.account = address_account(0xc1);
    watched.address = Some([0xc1; 20]);
    watched.keys.iter_mut().for_each(|k| k.own = false);
    let signed = account(N0);
    let r = read_of(vec![], vec![watched.clone(), signed.clone()], point(1, 1, 1), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.account, node_api::hex::h(&[ME; 20]));
    let mut unread = signed;
    unread.unread = true;
    let r = read_of(vec![], vec![unread, watched], point(1, 1, 1), None);
    assert_eq!(awards::view(&r, &info(ChainState::Live)), Err(ChainApiError::Unavailable));
}

// ------------------------------------------------------------ me

/// Each of this computer's keys with the wallet whose authorization names
/// it on the chain, and the first key's wallet first; with none named, the
/// grant's account; with no driver, 503.
#[test]
fn me_names_each_key_and_its_wallet() {
    use crate::{Mine, MineFn};
    let mine = Mine { keys: vec![(b32(0x61), pubkey(0x61)), (b32(0x70), pubkey(0x70))], grant: Some([0xd1; 20]) };
    let r = Arc::new(read_of(vec![], vec![account(N0)], point(1, 1, 1), None));
    let got = crate::me::view(&mine, Some(&r));
    assert_eq!(got.keys.len(), 2);
    assert_eq!(
        (got.keys[0].code.as_str(), got.keys[0].wallet.clone()),
        ("9f3a2c61", Some(node_api::hex::h(&[ME; 20])))
    );
    assert_eq!(got.keys[1].wallet, None, "a key no authorization names");
    assert_eq!(got.wallet, got.keys[0].wallet);
    let before = crate::me::view(&mine, None);
    assert_eq!(before.wallet, Some(node_api::hex::h(&[0xd1; 20])), "the grant's account before the chain names a key");
    let read_fn: crate::ReadFn = Arc::new(|| None);
    let api = EngineChainApi::new(read_fn.clone(), Arc::new(|| info(ChainState::Live)));
    assert_eq!(api.me(), Err(ChainApiError::Unavailable));
    let m: MineFn = Arc::new(move || mine.clone());
    assert!(EngineChainApi::new(read_fn, Arc::new(|| info(ChainState::Live))).with_mine(m).me().is_ok());
}

// ------------------------------------------------------------ round 2

/// Demo A2: a pass finalizes more while a route holds the previous read.
/// The read counts no block final above its own finalized one unless it
/// holds it, so its totals don't move and identity 2 holds.
#[test]
fn a_read_held_across_a_finalization_keeps_its_totals() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, friend, me, 5 * E, E / 100, chain_tx::codes::OK)];
    let mut b2 = block(2, 2, N0);
    b2.txs = vec![transfer(1, me, friend, E, E / 100, chain_tx::codes::OK)];
    let mut acc = account(N0);
    acc.spendable = 4 * E - E / 100;
    let mut r = read_of(vec![b1], vec![acc], point(2, 2, 2), None);
    {
        let mut ix = r.index.write().unwrap();
        ix.kept(b2).unwrap();
    }
    r.above_final.insert(b32(2));
    let before = awards::view(&r, &info(ChainState::Live)).unwrap();
    // The next pass: block 2 final, and block 3, which this read never saw.
    let mut b3 = block(3, 3, N0);
    b3.txs = vec![transfer(2, me, friend, 2 * E, E / 100, chain_tx::codes::OK)];
    {
        let mut ix = r.index.write().unwrap();
        ix.kept(b3).unwrap();
        ix.finalized(&[b32(2), b32(3)], &[]).unwrap();
    }
    let after = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(after.totals, before.totals, "the read's own chain, before and after");
    let t = &after.totals;
    assert_eq!((t.received.0, t.sent.0), (5 * E, E));
    assert_eq!(t.released.0 + t.fees_earned.0 + t.received.0 - t.sent.0 - t.fees_paid.0, after.spendable.0);
}

/// Demo A3: finals at heights 1 and 3, the record finalizing 2 lost. The
/// ledger starts above the hole, and says so.
#[test]
fn a_hole_in_the_finals_moves_the_ledgers_start_above_it() {
    let mut blocks = Vec::new();
    for (i, day) in [(1u8, N0), (2, N0), (3, N0 + 1)] {
        let mut b = block(i, u64::from(i), day);
        b.settled = vec![unit(0x61, day - 1, E, E, E / 10, 0)];
        blocks.push(b);
    }
    let mut ix = Index::in_memory();
    for b in blocks {
        ix.kept(b).unwrap();
    }
    ix.finalized(&[b32(1)], &[]).unwrap();
    ix.finalized(&[b32(3)], &[]).unwrap();
    assert_eq!(ix.complete_from(), Some(3));
    let mut r = read_of(vec![], vec![account(N0 + 1)], point(3, SLOTS + 1, 3), None);
    r.finalized = point(3, SLOTS + 1, 3);
    r.index = Arc::new(RwLock::new(ix));
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    assert_eq!(v.totals_from_day, Some(N0 + 1));
    assert_eq!(v.totals.fees_earned.0, E / 10, "block 3's alone");
    // Day N0 settled in block 3, but its blocks are 1 and the lost 2: no
    // count for it, nor for N0 - 1.
    let days = awards::days(&r, &info(ChainState::Live), None, None).unwrap().days;
    let blocks: Vec<(u32, Option<u32>)> = days.iter().map(|d| (d.day, d.blocks)).collect();
    assert_eq!(blocks, vec![(N0, None), (N0 - 1, None)], "before the ledger's whole days, null");
}

/// An engine begun at a finalized checkpoint holds no block yet: its
/// ledger starts above the checkpoint, the day after the head's.
#[test]
fn a_ledger_begun_at_a_checkpoint_starts_above_it() {
    let mut r = read_of(vec![], vec![account(N0 + 5)], point(5_000, 5_000, 9), None);
    r.finalized = point(5_000, 5_000, 9);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let head_day = u32::try_from(r.head.time_ms / DAY_MS).unwrap();
    assert_eq!(v.totals_from_day, Some(head_day + 1));
    let anchor = read_of(vec![], vec![account(N0)], point(0, 0, 9), None);
    let mut anchor = anchor;
    anchor.finalized = point(0, 0, 9);
    assert_eq!(awards::view(&anchor, &info(ChainState::Live)).unwrap().totals_from_day, None, "at the anchor");
}

// ------------------------------------------------------------ transfers

/// A read over: block 1 final at 1,000 ms after its slot (a transfer
/// sent), block 2 on the read's chain (one received), block 3 on it too
/// (a transfer the block ran when the balance no longer covered it).
fn transfers_read() -> ChainRead {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, me, friend, 3 * E, E / 100, chain_tx::codes::OK)];
    let mut b2 = block(2, 2, N0);
    b2.txs = vec![transfer(1, friend, me, 5 * E, E / 100, chain_tx::codes::OK)];
    let mut b3 = block(3, 3, N0);
    b3.txs = vec![transfer(2, me, friend, 50 * E, E / 100, chain_tx::codes::INSUFFICIENT_BALANCE)];
    let mut r = read_of(vec![], vec![account(N0)], point(3, 3, 3), None);
    {
        let mut ix = r.index.write().unwrap();
        for b in [b1, b2, b3] {
            ix.kept(b).unwrap();
        }
        ix.finalized_at(&[b32(1)], &[], N0 as u64 * DAY_MS + 1_000).unwrap();
    }
    r.finalized = point(1, 1, 1);
    r.above_final = [b32(2), b32(3)].into_iter().collect();
    r
}

/// Newest first, each with its direction, counterparty, fee and state:
/// final with its final time, in a block with its expected one, failed
/// with its code and words.
#[test]
fn the_transfers_are_listed_newest_first_with_their_states() {
    let r = transfers_read();
    let l = crate::transfers::list(&r, &[], None, 20).unwrap();
    assert!(!l.more);
    let states: Vec<(TransferState, Direction, u64)> =
        l.transfers.iter().map(|t| (t.state, t.dir, t.height.unwrap())).collect();
    assert_eq!(
        states,
        vec![
            (TransferState::Failed, Direction::Out, 3),
            (TransferState::InBlock, Direction::In, 2),
            (TransferState::Final, Direction::Out, 1),
        ]
    );
    let (failed, in_block, fin) = (&l.transfers[0], &l.transfers[1], &l.transfers[2]);
    assert_eq!(failed.error.as_ref().map(|e| e.code.as_str()), Some("0x1007"));
    assert!(failed.error.as_ref().unwrap().words.contains("no longer covered"));
    assert_eq!(failed.fee, Some(Amount(E / 100)), "its fee was charged");
    assert_eq!(in_block.counterparty, node_api::hex::h(&[0xb1; 20]));
    assert_eq!(in_block.final_eta, Some(in_block.time + 600_000));
    assert_eq!((fin.final_time, fin.final_eta), (Some(N0 as u64 * DAY_MS + 1_000), None));
    // L7: once the pass's time reaches the estimate, with the block still
    // not final, there is none.
    let mut stalled = r.clone();
    stalled.at_ms = in_block.time + 600_000;
    let l2 = crate::transfers::list(&stalled, &[], None, 20).unwrap();
    assert_eq!((l2.transfers[1].state, l2.transfers[1].final_eta), (TransferState::InBlock, None));
    assert_eq!((fin.amount.0, fin.max_fee.0), (3 * E, 10 * (E / 100)));
    assert!(fin.error.is_none() && in_block.error.is_none());
}

/// Pages follow `before`, at most `limit` each, `more` while any follow;
/// the limit is held to 1 to 100, and an unknown `before` is not found.
#[test]
fn the_transfers_page_after_before() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let blocks: Vec<IndexBlock> = (1..=5u8)
        .map(|i| {
            let mut b = block(i, u64::from(i), N0);
            b.txs = vec![transfer(u32::from(i), me, friend, E, E / 100, chain_tx::codes::OK)];
            b
        })
        .collect();
    let r = read_of(blocks, vec![account(N0)], point(5, 5, 5), None);
    let p1 = crate::transfers::list(&r, &[], None, 2).unwrap();
    assert_eq!((p1.transfers.len(), p1.more), (2, true));
    let p2 = crate::transfers::list(&r, &[], Some(&p1.transfers[1].id), 2).unwrap();
    assert_eq!(p2.transfers.iter().map(|t| t.height.unwrap()).collect::<Vec<_>>(), vec![3, 2]);
    let p3 = crate::transfers::list(&r, &[], Some(&p2.transfers[1].id), 2).unwrap();
    assert_eq!((p3.transfers.len(), p3.more), (1, false));
    assert_eq!(crate::transfers::list(&r, &[], None, 0).unwrap().transfers.len(), 1, "at least one");
    assert_eq!(crate::transfers::list(&r, &[], None, 1_000).unwrap().transfers.len(), 5);
    let unknown = node_api::hex::h32(&b32(0x99));
    let empty = crate::transfers::list(&r, &[], Some(&unknown), 2).unwrap();
    assert_eq!((empty.transfers.len(), empty.more), (0, false), "a cursor never seen: an empty page, as the fake");
    assert!(matches!(crate::transfers::list(&r, &[], Some("0x12"), 2), Err(ChainApiError::BadRequest(_))));
}

/// One transfer by its id: this account's only, on the read's chain.
#[test]
fn one_transfer_is_found_by_its_id() {
    let r = transfers_read();
    let id = crate::transfers::list(&r, &[], None, 20).unwrap().transfers[1].id.clone();
    assert_eq!(crate::transfers::one(&r, &id).unwrap().state, TransferState::InBlock);
    let mut others = block(4, 4, N0);
    others.txs = vec![transfer(7, address_account(0xc1), address_account(0xc2), E, 1, chain_tx::codes::OK)];
    r.index.write().unwrap().kept(others).unwrap();
    let mut r = r;
    r.above_final.insert(b32(4));
    let theirs = node_api::hex::h32(&[7 + 0x30; 32]);
    assert_eq!(crate::transfers::one(&r, &theirs), Err(ChainApiError::NotFound), "not this account's");
    assert!(matches!(crate::transfers::one(&r, "nope"), Err(ChainApiError::BadRequest(_))));
}

/// A row a rebuild read has no result: final, with no fee, never failed
/// or moved by its look.
#[test]
fn a_rebuilt_transfer_reads_final_with_no_fee() {
    let mut b1 = block(1, 1, N0);
    let mut t = transfer(0, address_account(ME), address_account(0xb1), E, E, chain_tx::codes::OK);
    t.result = None;
    b1.txs = vec![t];
    b1.executed = false;
    let r = read_of(vec![b1], vec![account(N0)], point(1, 1, 1), None);
    let t = &crate::transfers::list(&r, &[], None, 20).unwrap().transfers[0];
    assert_eq!((t.state, t.fee, t.error.clone()), (TransferState::Final, None, None));
    assert!(!t.result_recorded, "L1: the page says the result wasn't recorded");
}

// ------------------------------------------------------------ batches

/// A BATCH_TRANSFER (rule version 18) at `position` in block `b`, id
/// `tx`, from `from`, paying `outs` (an address account's byte, amount),
/// the outputs to `held` held, its result `code_` with a fee of E/100.
fn with_batch(b: &mut IndexBlock, position: u32, tx: u8, from: B32, outs: &[(u8, u128)], held: &[u8], code_: u16) {
    use chain_node::store::index::extra::{Made, Outputs, TxExtra};
    let mut t = transfer(position, from, from, 0, E / 100, code_);
    (t.tx_id, t.op_type, t.transfer) = (b32(tx), code::BATCH_TRANSFER, None);
    b.txs.push(t);
    let made = outs
        .iter()
        .filter(|(n, _)| held.contains(n))
        .map(|(n, x)| Made { pending_id: [*n ^ tx; 32], recipient: [*n; 20], amount: *x, expires_ms: T0 + 30 * DAY_MS })
        .collect();
    let to = outs.iter().map(|(n, x)| (address_account(*n), *x)).collect();
    b.extra.held_known = true;
    b.extra.txs.push(TxExtra {
        position,
        made,
        outputs: Some(Box::new(Outputs { asset: Rules::v1(NID).currency_asset, to })),
        ..TxExtra::default()
    });
}

/// A batch on `/transfers` is a row per output: its sender sees each
/// output in order, its recipient its own, each row with that output's
/// amount and held credit and the batch's id, fee and state.
#[test]
fn a_batch_is_a_row_per_output() {
    use node_api::chain::HeldState;
    use node_api::hex::h;
    let me = address_account(ME);
    let mut b1 = block(1, 1, N0);
    with_batch(&mut b1, 0, 0x41, me, &[(0xb1, 2 * E), (0xb2, 3 * E), (0xb3, 5 * E)], &[0xb2], chain_tx::codes::OK);
    let r = read_of(vec![b1], vec![account(N0)], point(1, 1, 1), None);
    let mine = crate::transfers::list(&r, &[], None, 20).unwrap();
    let rows: Vec<(String, u128, Option<HeldState>)> =
        mine.transfers.iter().map(|t| (t.counterparty.clone(), t.amount.0, t.held.map(|x| x.state))).collect();
    assert_eq!(
        rows,
        vec![
            (h(&[0xb1; 20]), 2 * E, None),
            (h(&[0xb2; 20]), 3 * E, Some(HeldState::Waiting)),
            (h(&[0xb3; 20]), 5 * E, None)
        ]
    );
    let id = node_api::hex::h32(&b32(0x41));
    for t in &mine.transfers {
        assert_eq!((&t.id, t.dir, t.fee, t.state), (&id, Direction::Out, Some(Amount(E / 100)), TransferState::Final));
    }
    assert_eq!(crate::transfers::one(&r, &id).unwrap().counterparty, h(&[0xb1; 20]), "the first output's row");
    assert!(mine.transfers.iter().all(|t| t.batch_of == Some(3)), "each row says how many payments the batch made");
    {
        // The transaction's page: each payment's held credit, in the body's order.
        let ix = r.index.read().unwrap();
        let at = ix.tx(&b32(0x41), &r).unwrap();
        let (b, t) = ix.tx_at(&at).unwrap();
        let each = crate::held::held_outputs(&ix, b, t, &r).expect("a batch's");
        assert_eq!(
            each.iter().map(|x| x.map(|h| h.state)).collect::<Vec<_>>(),
            vec![None, Some(HeldState::Waiting), None]
        );
    }
    let theirs = crate::transfers::list_of(&r, &address_account(0xb2), &[], None, 20).unwrap();
    let t = &theirs.transfers[..];
    assert_eq!(t.len(), 1, "a batch names a recipient once");
    assert_eq!(
        (t[0].dir, t[0].counterparty.clone(), t[0].amount.0, t[0].held.map(|x| x.state), &t[0].id),
        (Direction::In, h(&[ME; 20]), 3 * E, Some(HeldState::Waiting), &id)
    );
    // Failed: every row of both views reads failed, nothing held.
    let mut b2 = block(2, 2, N0);
    with_batch(&mut b2, 0, 0x42, me, &[(0xb1, 9 * E), (0xb2, E)], &[], 0x1007);
    let r = read_of(vec![b2], vec![account(N0)], point(2, 2, 2), None);
    let mine = crate::transfers::list(&r, &[], None, 20).unwrap().transfers;
    let theirs = crate::transfers::list_of(&r, &address_account(0xb1), &[], None, 20).unwrap().transfers;
    assert_eq!((mine.len(), theirs.len()), (2, 1));
    assert!(mine.iter().chain(&theirs).all(|t| t.state == TransferState::Failed && t.held.is_none()));
}

/// A rebuilt batch, its result not recorded: each row has its output's
/// amount from the bytes, final with no fee, as a rebuilt transfer.
#[test]
fn a_rebuilt_batch_reads_its_amounts() {
    let mut b1 = block(1, 1, N0);
    with_batch(&mut b1, 0, 0x41, address_account(ME), &[(0xb1, 2 * E), (0xb2, 3 * E)], &[], chain_tx::codes::OK);
    b1.txs[0].result = None;
    b1.executed = false;
    b1.extra.held_known = false;
    let r = read_of(vec![b1], vec![account(N0)], point(1, 1, 1), None);
    let rows = crate::transfers::list(&r, &[], None, 20).unwrap().transfers;
    assert_eq!(rows.iter().map(|t| t.amount.0).collect::<Vec<_>>(), vec![2 * E, 3 * E]);
    assert!(rows.iter().all(|t| t.state == TransferState::Final && t.fee.is_none() && !t.result_recorded));
    assert!(rows.iter().all(|t| !t.held_unknown), "a rule set that holds nothing");
    // Under a rule set that holds transfers, each output's row says its
    // held state is unknown: the block's held rows weren't recorded.
    let mut r = r;
    r.schedule = Arc::new(sched().map_rule_sets(|x| Rules { held_transfers: true, ..x.clone() }));
    let rows = crate::transfers::list(&r, &[], None, 20).unwrap().transfers;
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|t| t.held_unknown && t.held.is_none()));
}

/// A page never splits a batch nor comes up short while more follow: a
/// boundary inside the sender's batch of three outputs takes the batch
/// whole, and the next page starts below it. At every limit, paging
/// through gives every row once, in order.
#[test]
fn a_page_boundary_inside_a_batch_takes_the_batch_whole() {
    let (me, friend) = (address_account(ME), address_account(0xb1));
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, me, friend, E, E / 100, chain_tx::codes::OK)];
    let mut b2 = block(2, 2, N0);
    with_batch(&mut b2, 0, 0x41, me, &[(0xb1, 2 * E), (0xb2, 3 * E), (0xb3, 4 * E)], &[], chain_tx::codes::OK);
    let mut b3 = block(3, 3, N0);
    b3.txs = vec![transfer(1, friend, me, 7 * E, E / 100, chain_tx::codes::OK)];
    let r = read_of(vec![b1, b2, b3], vec![account(N0)], point(3, 3, 3), None);
    let row = |t: &node_api::chain::Transfer| (t.id.clone(), t.counterparty.clone(), t.amount.0);
    let all: Vec<_> = crate::transfers::list(&r, &[], None, 100).unwrap().transfers.iter().map(row).collect();
    assert_eq!(all.iter().map(|r| r.2).collect::<Vec<_>>(), vec![7 * E, 2 * E, 3 * E, 4 * E, E]);
    for limit in 1..=6 {
        let (mut seen, mut before) = (Vec::new(), None::<String>);
        loop {
            let p = crate::transfers::list(&r, &[], before.as_deref(), limit).unwrap();
            assert!(p.transfers.len() >= limit || !p.more, "limit {limit}: never short while more follow");
            seen.extend(p.transfers.iter().map(row));
            if !p.more {
                break;
            }
            before = p.transfers.last().map(|t| t.id.clone());
        }
        assert_eq!(seen, all, "limit {limit}: every row once, in order");
    }
    let p = crate::transfers::list(&r, &[], None, 2).unwrap();
    assert_eq!((p.transfers.len(), p.more), (4, true), "the boundary after the batch's first row takes it whole");
}

/// A batch counts in the totals as its transfers would: its sender's sent
/// and fee, the recipient's received; a failed batch only its fee.
#[test]
fn a_batch_counts_in_the_totals() {
    let me = address_account(ME);
    let mut b1 = block(1, 1, N0 + 1);
    b1.settled = vec![unit(0x61, N0, 100 * E, 20 * E, 0, 80 * E)];
    let mut b2 = block(2, 2, N0 + 1);
    with_batch(&mut b2, 0, 0x41, me, &[(0xb1, 2 * E), (0xb2, 3 * E)], &[0xb2], chain_tx::codes::OK);
    with_batch(&mut b2, 1, 0x42, address_account(0xb1), &[(ME, 7 * E), (0xc1, E)], &[], chain_tx::codes::OK);
    with_batch(&mut b2, 2, 0x43, me, &[(0xb1, 50 * E)], &[], 0x1007);
    let mut acc = account(N0 + 1);
    acc.spendable = 20 * E - 5 * E + 7 * E - 2 * (E / 100);
    acc.vesting = 80 * E;
    let r = read_of(vec![b1, b2], vec![acc], point(2, SLOTS + 2, 2), None);
    let v = awards::view(&r, &info(ChainState::Live)).unwrap();
    let t = &v.totals;
    assert_eq!((t.sent.0, t.received.0, t.fees_paid.0), (5 * E, 7 * E, 2 * (E / 100)));
    assert_eq!(t.released.0, 20 * E, "nothing a batch moved shows as released");
}

/// An address: whether it is this account, when this account last sent
/// to it, and whether it has signed on the chain, which the head's state
/// gives through a query.
#[test]
fn an_address_says_whether_it_signed_and_when_it_was_last_paid() {
    use chain_node::read::ports::Reading;
    use chain_node::read::RosterRead;
    use chain_state::State;
    struct NoLists;
    impl RosterRead for NoLists {
        fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
            None
        }
    }
    let r = Arc::new(transfers_read());
    let mut head = State::new();
    chain_state::records::write(&mut head, &chain_state::keys::receivable(&[0xb1; 20]), vec![]).unwrap();
    let (head, fin) = (Arc::new(head), Arc::new(State::new()));
    let s = Arc::new(sched());
    let driver: crate::AskFn = Arc::new(move |q| {
        q(&Reading {
            head: &*head,
            head_root: b32(3),
            finalized: &*fin,
            finalized_root: b32(1),
            schedule: &s,
            rosters: &NoLists,
            blocks: &chain_node::read::NoBlocks,
            tdh: None,
        });
        true
    });
    let read = r.clone();
    let read_fn: crate::ReadFn = Arc::new(move || Some(read.clone()));
    let api = EngineChainApi::new(read_fn.clone(), Arc::new(|| info(ChainState::Live))).with_ask(driver);
    let friend = api.address(&node_api::hex::h(&[0xb1; 20])).unwrap();
    assert!(friend.signed && !friend.own);
    assert_eq!(
        friend.last_sent,
        Some(r.index.read().unwrap().block(&b32(3)).unwrap().time_ms),
        "the latest sent, failed or not"
    );
    let me = api.address(&node_api::hex::h(&[ME; 20])).unwrap();
    assert!(me.own && !me.signed && me.last_sent.is_none());
    assert!(matches!(api.address("0x1234"), Err(ChainApiError::BadRequest(_))));
    let no_driver = EngineChainApi::new(read_fn, Arc::new(|| info(ChainState::Live)));
    assert_eq!(no_driver.address(&node_api::hex::h(&[0xb1; 20])), Err(ChainApiError::Unavailable));
}

// ------------------------------------------------------------ the review's transfer cases

/// M5 and L2: a page after waiting transfers continues into the index; a
/// cursor whose block a head move took away still places, by its height
/// and position, and the page goes on below it.
#[test]
fn pages_cross_from_waiting_to_the_index_and_survive_a_head_move() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let blocks: Vec<IndexBlock> = (1..=4u8)
        .map(|i| {
            let mut b = block(i, u64::from(i), N0);
            b.txs = vec![transfer(u32::from(i), me, friend, E, E / 100, chain_tx::codes::OK)];
            b
        })
        .collect();
    let r = read_of(blocks, vec![account(N0)], point(4, 4, 4), None);
    let waiting = |id: u8| node_api::chain::Transfer {
        id: node_api::hex::h32(&[id; 32]),
        dir: Direction::Out,
        counterparty: node_api::hex::h(&[0xb1; 20]),
        amount: Amount(E),
        fee: None,
        max_fee: Amount(E),
        state: TransferState::WaitingForBlock,
        height: None,
        time: 0,
        final_time: None,
        final_eta: None,
        safe: false,
        error: None,
        result_recorded: true,
        held: None,
        held_unknown: false,
        fee_paid_by: None,
        batch_of: None,
    };
    let w = vec![waiting(0xa0), waiting(0xa1)];
    let p1 = crate::transfers::list(&r, &w, None, 3).unwrap();
    let kinds = |l: &node_api::chain::TransferList| l.transfers.iter().map(|t| t.height).collect::<Vec<_>>();
    assert_eq!((kinds(&p1), p1.more), (vec![None, None, Some(4)], true));
    let p2 = crate::transfers::list(&r, &w, Some(&p1.transfers[2].id), 3).unwrap();
    assert_eq!((kinds(&p2), p2.more), (vec![Some(3), Some(2), Some(1)], false));
    let full = crate::transfers::list(&r, &w, None, 2).unwrap();
    assert_eq!((kinds(&full), full.more), (vec![None, None], true), "the index follows");
    let after_waiting = crate::transfers::list(&r, &w, Some(&w[1].id), 2).unwrap();
    assert_eq!(kinds(&after_waiting), vec![Some(4), Some(3)]);
    // Block 3 leaves the read's chain: a cursor in it still places.
    let mut moved = r.clone();
    moved.finalized = point(2, 2, 0xf1);
    let cursor = p2.transfers[0].id.clone();
    let p = crate::transfers::list(&moved, &[], Some(&cursor), 5).unwrap();
    assert_eq!(kinds(&p), vec![Some(2), Some(1)], "below the cursor's place");
}

/// A transfer this node sent that no block holds yet, txId `[id; 32]`.
fn waiting_transfer(id: u8) -> node_api::chain::Transfer {
    node_api::chain::Transfer {
        id: node_api::hex::h32(&[id; 32]),
        dir: Direction::Out,
        counterparty: node_api::hex::h(&[0xb1; 20]),
        amount: Amount(E),
        fee: None,
        max_fee: Amount(E),
        state: TransferState::WaitingForBlock,
        height: None,
        time: 0,
        final_time: None,
        final_eta: None,
        safe: false,
        error: None,
        result_recorded: true,
        held: None,
        held_unknown: false,
        fee_paid_by: None,
        batch_of: None,
    }
}

/// The explorer's page of waiting transfers alone reaches no block: whole
/// when the index counts from the chain's first day and holds the read's
/// head, and not while the index hasn't kept the head yet.
#[test]
fn a_page_of_waiting_transfers_alone_is_whole_when_the_index_holds_the_read() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b = block(1, 1, N0);
    b.txs = vec![transfer(0, me, friend, E, E / 100, chain_tx::codes::OK)];
    let r = read_of(vec![b], vec![account(N0)], point(1, 1, 1), None);
    let w = vec![waiting_transfer(0xa0), waiting_transfer(0xa1)];
    let mine = node_api::hex::h(&[ME; 20]);
    let page = |r: &ChainRead| {
        crate::explorer::account_txs(r, &info(ChainState::Live), &w, &|_| None, &mine, None, 2).unwrap()
    };
    let l = page(&r);
    assert_eq!((l.transactions.len(), l.complete, l.ratings_received_from), (2, true, None), "{l:?}");
    let mut ahead = r.clone();
    ahead.head = point(2, 2, 2);
    let l = page(&ahead);
    assert_eq!((l.transactions.len(), l.complete), (2, false), "the index lacks the read's head");
}

/// Mutants C and D: a failed transfer in a final block reads failed with
/// its final time; a block finalized in the index above the read's own
/// finalized one reads in a block, not final.
#[test]
fn a_failed_final_transfer_and_a_final_above_the_read() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, me, friend, 50 * E, E / 100, chain_tx::codes::INSUFFICIENT_BALANCE)];
    let mut b2 = block(2, 2, N0);
    b2.txs = vec![transfer(1, me, friend, E, E / 100, chain_tx::codes::OK)];
    let mut r = read_of(vec![], vec![account(N0)], point(2, 2, 2), None);
    {
        let mut ix = r.index.write().unwrap();
        ix.kept(b1).unwrap();
        ix.kept(b2).unwrap();
        ix.finalized_at(&[b32(1), b32(2)], &[], 77).unwrap();
    }
    r.finalized = point(1, 1, 1);
    r.above_final.insert(b32(2));
    let l = crate::transfers::list(&r, &[], None, 5).unwrap();
    let (newer, failed) = (&l.transfers[0], &l.transfers[1]);
    assert_eq!((failed.state, failed.final_time), (TransferState::Failed, Some(77)), "failed, final");
    assert_eq!((newer.state, newer.final_time), (TransferState::InBlock, None), "final only after this read");
}

/// L3 and L4: an address's last_sent is the latest transfer that moved,
/// not a failed one; an incoming transfer's counterparty is the account
/// that sent it.
#[test]
fn last_sent_counts_what_moved_and_the_counterparty_is_the_sender() {
    let me = address_account(ME);
    let friend = address_account(0xb1);
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, me, friend, E, E / 100, chain_tx::codes::OK)];
    b1.time_ms = 1_000;
    let mut b2 = block(2, 2, N0);
    b2.txs = vec![transfer(1, me, friend, 50 * E, E / 100, chain_tx::codes::INSUFFICIENT_BALANCE)];
    b2.time_ms = 2_000;
    let mut b3 = block(3, 3, N0);
    b3.txs = vec![transfer(2, friend, me, E, E / 100, chain_tx::codes::OK)];
    let r = read_of(vec![b1, b2, b3], vec![account(N0)], point(3, 3, 3), None);
    let a = crate::transfers::address(&r, &[0xb1; 20]).unwrap();
    assert_eq!(a.last_sent, Some(1_000), "the failed one at 2,000 moved nothing");
    let incoming = &crate::transfers::list(&r, &[], None, 1).unwrap().transfers[0];
    assert_eq!((incoming.dir, incoming.counterparty.clone()), (Direction::In, node_api::hex::h(&[0xb1; 20])));
}

/// A created asset's transfers (rule version 12) are never the currency's:
/// `/transfers`, `/transfers/{id}` and `last_sent` hold the currency
/// alone, so the Account card and the histories never show one as an
/// amount of it. Someone sending a made-up asset to this validator's
/// wallet shows nowhere in them; a page of the list walks past a run of
/// such transfers to the currency's.
#[test]
fn a_created_assets_transfers_are_not_the_currencys() {
    let me = address_account(ME);
    let stranger = address_account(0xb2);
    let friend = address_account(0xb1);
    let made_up = |position: u32, from: B32, to: B32| {
        let mut t = transfer(position, from, to, 1_000_000 * E, E / 100, chain_tx::codes::OK);
        t.transfer.as_mut().unwrap().asset_id = [0xa7; 32];
        t
    };
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, friend, me, 2 * E, E / 100, chain_tx::codes::OK)];
    b1.time_ms = 1_000;
    let mut b2 = block(2, 2, N0);
    // a stranger's made-up asset, five times, and this wallet sending some
    // of it on to its friend
    b2.txs = (1..=5).map(|i| made_up(i, stranger, me)).chain([made_up(6, me, friend)]).collect();
    b2.time_ms = 2_000;
    let r = read_of(vec![b1, b2], vec![account(N0)], point(2, 2, 2), None);
    let all = crate::transfers::list(&r, &[], None, 10).unwrap();
    assert_eq!(all.transfers.len(), 1, "the currency's alone");
    assert_eq!((all.transfers[0].amount.0, all.more), (2 * E, false));
    // a page of one walks past the six to the currency's
    let one = crate::transfers::list(&r, &[], None, 1).unwrap();
    assert_eq!(one.transfers.len(), 1);
    assert_eq!(one.transfers[0].amount.0, 2 * E);
    assert_eq!(
        crate::transfers::list_of(&r, &me, &[], None, 10).unwrap().transfers.len(),
        1,
        "an account's list likewise"
    );
    assert_eq!(crate::transfers::one(&r, &node_api::hex::h32(&[0x31; 32])).err(), Some(ChainApiError::NotFound));
    // sending the made-up asset to the friend is not sending it the currency
    assert_eq!(crate::transfers::address(&r, &[0xb1; 20]).unwrap().last_sent, None);
}

/// More of another asset's transfers on top than one page walks (a run of
/// dust anyone can send): the page holds none, says more follow and where
/// the next page starts, and from there the currency's older transfer is
/// still reached.
#[test]
fn a_page_past_a_long_run_of_another_assets_transfers_says_where_to_go_on() {
    let me = address_account(ME);
    let stranger = address_account(0xb2);
    let mut b1 = block(1, 1, N0);
    b1.txs = vec![transfer(0, stranger, me, 2 * E, E / 100, chain_tx::codes::OK)];
    let mut b2 = block(2, 2, N0);
    let run = 10_050u32;
    b2.txs = (0..run)
        .map(|i| {
            // the helper's ID is one byte of its position: each its own here
            let mut t = transfer(0, stranger, me, 1, E / 100, chain_tx::codes::OK);
            (t.position, t.nonce) = (i, u64::from(i));
            t.transfer.as_mut().unwrap().asset_id = [0xa7; 32];
            t.tx_id = [0x40; 32];
            t.tx_id[..4].copy_from_slice(&i.to_be_bytes());
            t
        })
        .collect();
    let r = read_of(vec![b1, b2], vec![account(N0)], point(2, 2, 2), None);
    let first = crate::transfers::list(&r, &[], None, 10).unwrap();
    assert!(first.transfers.is_empty() && first.more, "a page of none, more to come");
    let next = first.next.clone().expect("where the next page starts");
    let rest = crate::transfers::list(&r, &[], Some(&next), 10).unwrap();
    assert_eq!(rest.transfers.len(), 1);
    assert_eq!(rest.transfers[0].amount.0, 2 * E, "the currency's older transfer, reached");
    assert!(!rest.more && rest.next.is_none(), "nothing older, so no cursor");
}

// ------------------------------------------------------------ draft and submit

mod send_flow {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use chain_node::read::ports::{OwnReply, Reading};
    use chain_node::read::RosterRead;
    use chain_node::shell::{Added, Refused};
    use chain_state::State;
    use chain_tx::codes::Reject;
    use chain_tx::envelope::{admit, SignedTx};
    use chain_tx::testing::Wallet;
    use node_api::chain::{
        Amount, ChainApi, ChainApiError, ChainState, SignedDraft, TransferDraftRequest, TransferState,
    };
    use node_api::hex::{h, h32};

    use super::*;
    use crate::{AskFn, EngineChainApi, ReadFn, SubmitFn};

    struct NoLists;
    impl RosterRead for NoLists {
        fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
            None
        }
    }

    fn wallet() -> Wallet {
        Wallet::from_seed(b"c2 send test wallet")
    }

    /// This computer's account: the test wallet's address account, holding
    /// `spendable`.
    fn holder(spendable: u128) -> chain_node::read::AccountRead {
        let w = wallet();
        let mut a = account(N0);
        a.account = w.key_id();
        a.address = Some(w.address());
        a.spendable = spendable;
        a
    }

    /// The routes over a read at `at_ms`, a driver whose head state holds
    /// the namespace's next nonce `next`, and a pool that answers `verdict`;
    /// the bytes the pool was handed.
    struct Rig {
        api: EngineChainApi,
        read: Arc<Mutex<Arc<ChainRead>>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        calls: Arc<AtomicUsize>,
    }

    fn make_rig(spendable: u128, verdict: fn(&[u8]) -> Option<Result<Added, Refused>>) -> Rig {
        make_rig_on(spendable, verdict, sched(), State::new())
    }

    /// [`make_rig`] under schedule `schedule`, the driver's head state `head`.
    fn make_rig_on(
        spendable: u128,
        verdict: fn(&[u8]) -> Option<Result<Added, Refused>>,
        schedule: Schedule,
        head: State,
    ) -> Rig {
        let mut r = read_of(vec![], vec![holder(spendable)], point(1, 1, 1), None);
        r.at_ms = T0 + 1_000_000;
        r.schedule = Arc::new(schedule.clone());
        r.base_fees = {
            let rules = Rules::v1(NID);
            crate::fees::floors(&chain_node::read::fee_rules_of(&rules).unwrap())
        };
        let read = Arc::new(Mutex::new(Arc::new(r)));
        let rf = read.clone();
        let read_fn: ReadFn = Arc::new(move || Some(rf.lock().unwrap().clone()));
        let head = Arc::new(head);
        let s = Arc::new(schedule);
        let ask: AskFn = Arc::new(move |q| {
            q(&Reading {
                head: &*head,
                head_root: b32(1),
                finalized: &*head,
                finalized_root: b32(1),
                schedule: &s,
                rosters: &NoLists,
                blocks: &chain_node::read::NoBlocks,
                tdh: None,
            });
            true
        });
        let sent = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(AtomicUsize::new(0));
        let (sent2, calls2) = (sent.clone(), calls.clone());
        let submit: SubmitFn = Arc::new(move |bytes: Vec<u8>, reply: OwnReply| {
            calls2.fetch_add(1, Ordering::SeqCst);
            let v = verdict(&bytes);
            sent2.lock().unwrap().push(bytes);
            reply(v);
            true
        });
        let api = EngineChainApi::new(read_fn, Arc::new(|| info(ChainState::Live))).with_ask(ask).with_submit(submit);
        Rig { api, read, sent, calls }
    }

    fn taken(bytes: &[u8]) -> Option<Result<Added, Refused>> {
        let tx = SignedTx::decode(bytes).ok()?;
        Some(Ok(Added { tx_id: tx.tx_id().ok()?, eligible_ms: 0 }))
    }

    fn sign(id: &str, w: &Wallet) -> String {
        h(&w.sign(&node_api::hex::parse32(id).unwrap()))
    }

    fn to() -> String {
        h(&[0x91; 20])
    }

    /// The draft is the wallet's transfer at principal zero with node-api's
    /// maxFee, the transfer's maxWork and no tip, valid from the head's slot
    /// start (the rig's head is behind the pass) to an hour after the pass;
    /// its typed data is chain-tx's schema's and its
    /// txId the digest a wallet signs. Signed, it is a 342-byte transfer
    /// admission takes.
    #[test]
    fn a_draft_is_the_wallets_transfer_and_signed_it_admits() {
        let rig = make_rig(1_000 * E, taken);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(5 * E))).unwrap();
        let msg = &d.typed_data["message"];
        assert_eq!(d.typed_data["primaryType"], "BalanceTransfer");
        assert_eq!(d.typed_data["domain"]["salt"], h32(&NID));
        assert_eq!(msg["header"]["principal"], h32(&[0; 32]));
        assert_eq!(msg["header"]["keyId"], h32(&wallet().key_id()));
        assert_eq!(
            (msg["header"]["maxFee"].as_str(), msg["header"]["maxWork"].as_str()),
            (Some("790200000000000000"), Some("185300"))
        );
        assert_eq!((msg["header"]["tipPerRU"].as_str(), msg["header"]["nonce"].as_str()), (Some("0"), Some("0")));
        assert_eq!(msg["header"]["nonceLane"], 0);
        assert_eq!(
            msg["body"]["recipient"],
            h32(&{
                let mut w = [0u8; 32];
                w[12..].copy_from_slice(&[0x91; 20]);
                w
            })
        );
        assert_eq!(msg["body"]["amount"], "5000000000000000000");
        let at = rig.read.lock().unwrap().at_ms;
        assert_eq!(d.expires, at + 3_600_000);
        let head = rig.read.lock().unwrap().head.time_ms;
        assert!(head < at - 60_000);
        assert_eq!(msg["header"]["notBefore"].as_str(), Some(head.to_string().as_str()));
        assert_eq!((d.fee.estimate.0, d.fee.most.0), (287_200_000_000_000_000, 790_200_000_000_000_000));
        let types = d.typed_data["types"].as_object().unwrap();
        assert!(["EIP712Domain", "BalanceTransfer", "TxHeader", "BalanceTransferBody"]
            .iter()
            .all(|t| types.contains_key(*t)));
        let s = rig
            .api
            .submit_transfer(SignedDraft {
                draft_id: d.draft_id.clone(),
                signature: sign(&d.tx_id, &wallet()),
                proof: None,
            })
            .unwrap();
        assert_eq!(s.id, d.tx_id);
        let bytes = rig.sent.lock().unwrap()[0].clone();
        assert_eq!(bytes.len() as u64, crate::fees::TRANSFER_BYTES, "1.3's size");
        let a = admit(&bytes, &Rules::v1(NID)).expect("admission takes it");
        assert_eq!(h32(&a.tx.tx_id().unwrap()), d.tx_id);
    }

    /// A transfer drafted while the head is behind the pass starts at the
    /// head's slot start, so the check at the head's next slot takes it,
    /// where a start a minute before the pass would be refused
    /// NOT_YET_VALID (0x0302); with the head at most a minute behind, a
    /// minute before the pass, as before.
    #[test]
    fn a_transfer_draft_starts_no_later_than_the_head() {
        let rig = make_rig(1_000 * E, taken);
        let head = rig.read.lock().unwrap().head;
        let tau = sched().slot_start_ms(head.slot + 1).unwrap();
        let header_of = |d: &node_api::chain::TransferDraft| {
            submit(&rig.api, d).unwrap();
            let bytes = rig.sent.lock().unwrap().last().unwrap().clone();
            SignedTx::decode(&bytes).unwrap().header
        };
        let at = rig.read.lock().unwrap().at_ms;
        assert!(tau < at - 60_000, "the rig's head is more than a minute behind");
        let first = header_of(&draft_to(&rig.api, 0x91, E));
        assert_eq!((first.not_before, first.expires_at), (head.time_ms, at + 3_600_000));
        assert_eq!(chain_tx::envelope::check_window(&first, tau), Ok(()));
        for lag in [30_000, 60_000] {
            let mut r = (**rig.read.lock().unwrap()).clone();
            r.at_ms = head.time_ms + lag;
            *rig.read.lock().unwrap() = Arc::new(r);
            let near = header_of(&draft_to(&rig.api, 0x92, E));
            assert_eq!(near.not_before, head.time_ms + lag - 60_000, "lag {lag}");
            assert_eq!(chain_tx::envelope::check_window(&near, tau), Ok(()), "lag {lag}");
        }
    }

    /// This computer's wallet signing with keyType 5 (a P-256 key) or 6 (a
    /// passkey), rule version 9: the draft's header names the key type,
    /// its fee counts the signature's work and bytes, and the signature
    /// with its proof submits, once. The rig's rule set with the passkeys
    /// row's key types.
    fn passkey_rig(address: [u8; 20], open: bool) -> Rig {
        let rig = make_rig(1_000 * E, taken);
        {
            let mut guard = rig.read.lock().unwrap();
            let mut r = (**guard).clone();
            r.accounts[0].account = chain_tx::hash::address_word(&address);
            r.accounts[0].address = Some(address);
            r.schedule = Arc::new(sched().map_rule_sets(move |r| {
                let mut r = r.clone();
                if open {
                    r.key_types.extend([5, 6]);
                }
                r
            }));
            *guard = Arc::new(r);
        }
        rig
    }

    #[test]
    fn a_passkey_wallets_transfer_drafts_and_submits_with_its_proof() {
        use chain_tx::testing::{P256Wallet, Passkey};
        let mut rules = Rules::v1(NID);
        rules.key_types.extend([5, 6]);
        let key1 = make_rig(1_000 * E, taken)
            .api
            .draft_transfer(TransferDraftRequest::new(to(), Amount(5 * E)))
            .unwrap()
            .fee
            .most
            .0;
        let p256 = P256Wallet::from_seed(b"c2 send test p256 key");
        let pk = Passkey::new(b"c2 send test passkey", "localhost");
        let mut most = Vec::new();
        for kt in [5u8, 6] {
            let address = if kt == 5 { p256.address() } else { pk.address() };
            let rig = passkey_rig(address, true);
            let req = || TransferDraftRequest::new(to(), Amount(5 * E));
            // Through the route's fields: key_type on the draft, proof on the submit.
            let d = rig.api.draft_transfer(TransferDraftRequest { key_type: Some(kt), ..req() }).unwrap();
            assert_eq!(d.typed_data["message"]["header"]["keyType"], kt, "keyType {kt}");
            most.push(d.fee.most.0);
            let tx_id = node_api::hex::parse32(&d.tx_id).unwrap();
            let entry = if kt == 5 { p256.entry(&tx_id) } else { pk.entry(&tx_id) };
            let signed = SignedDraft { draft_id: d.draft_id.clone(), signature: h(&entry.sig), proof: None };
            // No proof: refused before anything is sent.
            let no_proof = rig.api.submit_transfer(signed.clone());
            assert!(matches!(no_proof, Err(ChainApiError::BadRequest(_))), "{no_proof:?}");
            // Another key's signature and proof: not this wallet's.
            let other = P256Wallet::from_seed(b"c2 send test someone else");
            let wrong = other.entry(&tx_id);
            let forged = SignedDraft { draft_id: d.draft_id.clone(), signature: h(&wrong.sig), proof: None };
            let r = rig.api.submit_transfer_with_proof(forged, Some(&h(&wrong.proof)));
            assert!(matches!(r, Err(ChainApiError::Refused(ref x)) if x.code == "0x0201"), "{r:?}");
            assert_eq!(rig.calls.load(Ordering::SeqCst), 0);
            let proof = h(&entry.proof);
            let s = rig.api.submit_transfer(SignedDraft { proof: Some(proof.clone()), ..signed.clone() }).unwrap();
            assert_eq!(s.id, d.tx_id);
            assert_eq!(rig.api.submit_transfer_with_proof(signed, Some(&proof)).unwrap().id, d.tx_id, "a retry");
            assert_eq!(rig.calls.load(Ordering::SeqCst), 1, "sent once");
            let bytes = rig.sent.lock().unwrap()[0].clone();
            let counted = crate::fees::transfer_bytes(kt).unwrap();
            if kt == 5 {
                assert_eq!(bytes.len() as u64, counted, "the 33-byte key in the proof");
            } else {
                assert!(bytes.len() as u64 <= counted, "the fee counts a passkey's largest proof without a batch");
            }
            let a = admit(&bytes, &rules).expect("admission takes it");
            assert_eq!(a.tx.header.key_type, kt);
            assert_eq!(
                chain_tx::envelope::verify_signature(&a, None, &chain_tx::sig::Native).map(|r| r.signer()),
                Ok(Some(address))
            );
        }
        assert!(key1 < most[0] && most[0] < most[1], "{key1} {most:?}: more work and bytes, more fee");
        // A rule set that doesn't list them: refused in plain words.
        let rig = passkey_rig(p256.address(), false);
        let r = rig.api.draft_transfer_as(TransferDraftRequest::new(to(), Amount(5 * E)), 5);
        assert!(
            matches!(r, Err(ChainApiError::BadRequest(ref m)) if m == crate::api_mode::draft::NO_PASSKEY_WALLETS_WORDS)
        );
        // An Ethereum wallet's signature carries no proof.
        let rig = make_rig(1_000 * E, taken);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(5 * E))).unwrap();
        let signed = SignedDraft { draft_id: d.draft_id.clone(), signature: sign(&d.tx_id, &wallet()), proof: None };
        let r = rig.api.submit_transfer_with_proof(signed, Some("0x02"));
        assert!(matches!(r, Err(ChainApiError::BadRequest(_))), "{r:?}");
    }

    /// Sent, the transfer waits for a block first in the list, and expires
    /// when its hour passes with no block. A retry of the same signed draft
    /// answers as sent and sends nothing; another signature is draft_used.
    #[test]
    fn a_sent_transfer_waits_and_a_retry_answers_as_sent() {
        let rig = make_rig(1_000 * E, taken);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(5 * E))).unwrap();
        let signed = SignedDraft { draft_id: d.draft_id.clone(), signature: sign(&d.tx_id, &wallet()), proof: None };
        rig.api.submit_transfer(signed.clone()).unwrap();
        assert_eq!(rig.api.submit_transfer(signed).unwrap().id, d.tx_id, "a retry");
        assert_eq!(rig.calls.load(Ordering::SeqCst), 1, "sent once");
        let other = SignedDraft {
            draft_id: d.draft_id.clone(),
            signature: sign(&d.tx_id, &Wallet::from_seed(b"x")),
            proof: None,
        };
        assert!(matches!(rig.api.submit_transfer(other), Err(ChainApiError::Refused(r)) if r.code == "draft_used"));
        let l = rig.api.transfers(None, 20).unwrap();
        assert_eq!(
            (l.transfers[0].id.clone(), l.transfers[0].state),
            (d.tx_id.clone(), TransferState::WaitingForBlock)
        );
        assert_eq!(rig.api.transfer(&d.tx_id).unwrap().state, TransferState::WaitingForBlock);
        // The chain's time, the finalized block's, passing its expiry ends it.
        let later = {
            let mut r = (**rig.read.lock().unwrap()).clone();
            r.finalized.time_ms = d.expires;
            r
        };
        *rig.read.lock().unwrap() = Arc::new(later);
        assert_eq!(rig.api.transfer(&d.tx_id).unwrap().state, TransferState::Expired);
    }

    /// The nonce skips the transfers sent; a draft whose place a later
    /// send took, an unknown draft and an old one are draft_expired; a
    /// signature by another wallet is refused; the amount and its most fee
    /// must fit what the wallet holds after what is out.
    #[test]
    fn the_checks_before_sending() {
        let rig = make_rig(20 * E, taken);
        let req = || TransferDraftRequest::new(to(), Amount(5 * E));
        let d1 = rig.api.draft_transfer(req()).unwrap();
        // Another amount: the same request again is the same draft.
        let d2 = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(4 * E))).unwrap();
        assert_eq!(d2.typed_data["message"]["header"]["nonce"], "0", "a draft not sent takes no place");
        let bad = SignedDraft {
            draft_id: d1.draft_id.clone(),
            signature: sign(&d1.tx_id, &Wallet::from_seed(b"x")),
            proof: None,
        };
        assert!(matches!(rig.api.submit_transfer(bad), Err(ChainApiError::Refused(r)) if r.code == "0x0201"));
        rig.api
            .submit_transfer(SignedDraft {
                draft_id: d1.draft_id.clone(),
                signature: sign(&d1.tx_id, &wallet()),
                proof: None,
            })
            .unwrap();
        let late = SignedDraft { draft_id: d2.draft_id.clone(), signature: sign(&d2.tx_id, &wallet()), proof: None };
        assert!(matches!(rig.api.submit_transfer(late), Err(ChainApiError::Refused(r)) if r.code == "draft_expired"));
        let d3 = rig.api.draft_transfer(req()).unwrap();
        assert_eq!(d3.typed_data["message"]["header"]["nonce"], "1", "after the one sent");
        let unknown = SignedDraft { draft_id: "d-0".into(), signature: sign(&d3.tx_id, &wallet()), proof: None };
        assert!(
            matches!(rig.api.submit_transfer(unknown), Err(ChainApiError::Refused(r)) if r.code == "draft_expired")
        );
        // 20 held, 5.7902 out: 15 more and its most fee don't fit.
        let big = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(15 * E)));
        assert!(matches!(big, Err(ChainApiError::Refused(r)) if r.code == "0x1007"));
        let me = rig.api.draft_transfer(TransferDraftRequest::new(h(&wallet().address()), Amount(E)));
        assert!(matches!(me, Err(ChainApiError::Refused(r)) if r.code == "0x2901"));
        let zero = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(0)));
        assert!(matches!(zero, Err(ChainApiError::BadRequest(_))));
        let bad_sig = SignedDraft { draft_id: d3.draft_id.clone(), signature: "0x12".into(), proof: None };
        assert!(matches!(rig.api.submit_transfer(bad_sig), Err(ChainApiError::BadRequest(_))));
    }

    /// The pool's refusal is the route's 409 with its code and words; no
    /// pool is 503; no network announced is not_open.
    #[test]
    fn the_pools_verdict_and_the_closed_network() {
        fn refuse(_: &[u8]) -> Option<Result<Added, Refused>> {
            Some(Err(Refused::new(Reject::header(0x0305, 13))))
        }
        fn none(_: &[u8]) -> Option<Result<Added, Refused>> {
            None
        }
        let rig = make_rig(1_000 * E, refuse);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(E))).unwrap();
        let s = rig.api.submit_transfer(SignedDraft {
            draft_id: d.draft_id.clone(),
            signature: sign(&d.tx_id, &wallet()),
            proof: None,
        });
        // The shell gives no words for 0x0305: the route words it from
        // words.rs (H15, 11 Nov).
        assert!(
            matches!(s, Err(ChainApiError::Refused(r)) if r.code == "0x0305" && r.words.starts_with("The fee rose"))
        );
        assert!(rig.api.transfers(None, 20).unwrap().transfers.is_empty(), "nothing sent");
        let rig = make_rig(1_000 * E, none);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(E))).unwrap();
        let s = rig.api.submit_transfer(SignedDraft {
            draft_id: d.draft_id,
            signature: sign(&d.tx_id, &wallet()),
            proof: None,
        });
        assert_eq!(s, Err(ChainApiError::Unavailable));
        let closed = EngineChainApi::new(
            Arc::new(|| None),
            Arc::new(|| {
                let mut i = info(ChainState::Live);
                i.network_id = None;
                i
            }),
        );
        let d = closed.draft_transfer(TransferDraftRequest::new(to(), Amount(E)));
        assert!(matches!(d, Err(ChainApiError::Refused(r)) if r.code == "not_open"));
    }

    /// The pool's own records, every one in state `state`.
    fn pool_says(state: Option<chain_node::sm::mempool::Dropped>) -> crate::OwnFn {
        use chain_node::read::ports::OwnStates;
        use chain_node::shell::{OwnState, OwnTx};
        Arc::new(move |ids: Vec<B32>, reply: OwnStates| {
            let st = state.map_or(OwnState::Held, |w| OwnState::Dropped { why: w, at_ms: 1 });
            reply(ids.iter().map(|id| Some(OwnTx { tx_id: *id, bytes: vec![], sent_ms: 0, state: st })).collect());
            true
        })
    }

    /// A block at height `height` of the read's chain holding draft `d`'s
    /// transfer of `amount` from the wallet, and the head's spendable then.
    fn land(rig: &Rig, d: &node_api::chain::TransferDraft, amount: u128, height: u8, spendable: u128) {
        use chain_node::store::index::{IndexTx, TransferBody, TxOutcome};
        let mut r = (**rig.read.lock().unwrap()).clone();
        let mut recipient = [0u8; 32];
        recipient[12..].copy_from_slice(&[0x91; 20]);
        let tx = IndexTx {
            position: 0,
            tx_id: node_api::hex::parse32(&d.tx_id).unwrap(),
            op_type: chain_tx::ops::code::BALANCE_TRANSFER,
            principal: [0; 32],
            key_id: wallet().key_id(),
            nonce_lane: 0,
            nonce: u(&d.typed_data["message"]["header"]["nonce"]) as u64,
            max_fee: d.fee.most.0,
            transfer: Some(TransferBody {
                asset_id: Rules::v1(NID).currency_asset,
                amount,
                recipient_kind: chain_tx::ops::RECIPIENT_ADDRESS,
                recipient,
            }),
            result: Some(TxOutcome { code: chain_tx::codes::OK, detail: 0, fee_paid: E / 4, ru_used: 0 }),
        };
        let nonce = tx.nonce;
        let mut b = block(height, u64::from(height), N0);
        b.txs = vec![tx];
        r.index.write().unwrap().kept(b).unwrap();
        r.above_final.insert(b32(height));
        r.accounts[0].spendable = spendable;
        r.accounts[0].next_nonce = r.accounts[0].next_nonce.max(nonce + 1);
        *rig.read.lock().unwrap() = Arc::new(r);
    }

    fn u(v: &serde_json::Value) -> u128 {
        v.as_str().map(|s| s.parse().unwrap()).or_else(|| v.as_u64().map(u128::from)).unwrap()
    }

    fn send(api: &EngineChainApi, amount: u128) -> Result<node_api::chain::TransferDraft, ChainApiError> {
        let d = api.draft_transfer(TransferDraftRequest::new(to(), Amount(amount)))?;
        api.submit_transfer(SignedDraft {
            draft_id: d.draft_id.clone(),
            signature: sign(&d.tx_id, &wallet()),
            proof: None,
        })?;
        Ok(d)
    }

    /// H1, the review's probe: hold 20, send 5, and a block takes it, so
    /// the head holds 14.75. A second send of 10 (10.7902 with its most fee)
    /// is accepted: a transfer a block holds claims nothing more.
    #[test]
    fn a_send_after_the_first_is_in_a_block_is_accepted() {
        let rig = make_rig(20 * E, taken);
        let first = send(&rig.api, 5 * E).unwrap();
        land(&rig, &first, 5 * E, 2, 20 * E - 5 * E - E / 4);
        assert_eq!(rig.api.transfer(&first.tx_id).unwrap().state, TransferState::InBlock);
        let second = send(&rig.api, 10 * E).expect("accepted after inclusion");
        assert_ne!(second.tx_id, first.tx_id);
        // Before the block, the first still claims its amount and most fee.
        let rig = make_rig(20 * E, taken);
        send(&rig.api, 5 * E).unwrap();
        let over = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(15 * E)));
        assert!(matches!(over, Err(ChainApiError::Refused(r)) if r.code == "0x1007"));
    }

    /// `GET /chain/account/{account}/txs` for this computer's account: the
    /// transfers it sent that no block holds first, each at the nonce it
    /// was signed for, then the chain's, as `/transfers` orders them; paged
    /// from a cursor inside the waiting part and across into the chain's.
    #[test]
    fn an_accounts_transactions_hold_its_waiting_transfers_first() {
        let rig = make_rig(20 * E, taken);
        let sent: Vec<_> = [1, 2, 3].into_iter().map(|n| send(&rig.api, n * E).unwrap()).collect();
        land(&rig, &sent[0], E, 2, 20 * E - E - E / 4);
        let me = h(&wallet().address());
        let ids = |rows: &[node_api::chain::ChainTx]| rows.iter().map(|t| t.id.clone()).collect::<Vec<_>>();
        let all = rig.api.account_txs(&me, None, 20).unwrap();
        let transfers = rig.api.account_transfers(&me, None, 20).unwrap();
        let want: Vec<String> = transfers.transfers.iter().map(|t| t.id.clone()).collect();
        assert_eq!((ids(&all.transactions), all.more), (want.clone(), false));
        assert_eq!(all.transactions.len(), 3);
        for t in &all.transactions[..2] {
            assert_eq!(
                (t.state, t.block.is_none(), t.kind.as_str()),
                (TransferState::WaitingForBlock, true, "transfer")
            );
            let d = sent.iter().find(|d| d.tx_id == t.id).expect("one it sent");
            assert_eq!(
                u128::from(t.nonce),
                u(&d.typed_data["message"]["header"]["nonce"]),
                "the nonce it was signed for"
            );
        }
        assert_eq!(all.transactions[2].id, sent[0].tx_id, "the chain's, after");
        assert!(all.transactions[2].block.is_some());
        // One a page, each from the last one's ID: into the waiting part,
        // then across into the chain's.
        let (mut seen, mut cursor) = (Vec::new(), None::<String>);
        loop {
            let page = rig.api.account_txs(&me, cursor.as_deref(), 1).unwrap();
            seen.extend(ids(&page.transactions));
            if !page.more {
                break;
            }
            cursor = seen.last().cloned();
        }
        assert_eq!(seen, want);
        // From the first waiting one: the second, and the chain's.
        let rest = rig.api.account_txs(&me, Some(&want[0]), 2).unwrap();
        assert_eq!((ids(&rest.transactions), rest.more), (want[1..].to_vec(), false));
        // The landed transfer's recipient lists it, and none of the waiting.
        let recipient = h(&[0x91; 20]);
        assert_eq!(ids(&rig.api.account_txs(&recipient, None, 20).unwrap().transactions), vec![sent[0].tx_id.clone()]);
    }

    /// H2: a transfer this node's pool let go may still land through its
    /// peers. It reads waiting, with no words that invite a resend when the
    /// pool let it go for its own reasons (here evicted; for the reasons
    /// every pool shares, see the test after this one), and a
    /// new draft takes its nonce, so at most one of the two can land (no
    /// double payment) and none waits behind a gap. One the pool holds
    /// keeps its nonce: the next draft takes the one after.
    #[test]
    fn a_dropped_transfer_waits_and_a_resend_takes_its_nonce() {
        use chain_node::sm::mempool::Dropped;
        let rig = make_rig(1_000 * E, taken);
        let api = rig.api.clone().with_own(pool_says(Some(Dropped::Evicted)));
        let first = send(&api, 100 * E).unwrap();
        let t = api.transfer(&first.tx_id).unwrap();
        assert_eq!((t.state, t.error), (TransferState::WaitingForBlock, None), "may still land");
        let again = send(&api, 100 * E).expect("a resend");
        let nonce = |d: &node_api::chain::TransferDraft| d.typed_data["message"]["header"]["nonce"].clone();
        assert_eq!((nonce(&first), nonce(&again)), ("0".into(), "0".into()), "one nonce: at most one lands");
        let rig = make_rig(1_000 * E, taken);
        let held = rig.api.clone().with_own(pool_says(None));
        let first = send(&held, 100 * E).unwrap();
        let next = held.draft_transfer(TransferDraftRequest::new(to(), Amount(E))).unwrap();
        assert_eq!((nonce(&first), nonce(&next)), ("0".into(), "1".into()));
        // A draft made before the first was sent, on its nonce, is
        // overtaken while the pool holds the first.
        let rig = make_rig(1_000 * E, taken);
        let held = rig.api.clone().with_own(pool_says(None));
        let early = held.draft_transfer(TransferDraftRequest::new(to(), Amount(3 * E))).unwrap();
        send(&held, 100 * E).unwrap();
        let late = SignedDraft { draft_id: early.draft_id, signature: sign(&early.tx_id, &wallet()), proof: None };
        assert!(matches!(held.submit_transfer(late), Err(ChainApiError::Refused(r)) if r.code == "draft_expired"));
    }

    /// A transfer this node's pool let go for a reason every pool shares
    /// reads waiting, since a block may still take it, with why in `error`:
    /// fees past its `maxFee`, a wallet short of its reserve, its hour over.
    /// One let go for any other reason gets no words (H2: it may still
    /// land): evicted, beaten by another version, its nonce passed or past
    /// the window, or a code a restart's resend met. Once the chain's time
    /// passes its expiry, it reads expired as before. A pool that doesn't
    /// answer one read leaves the last answer standing.
    #[test]
    fn a_transfer_every_pool_lets_go_says_why_while_it_reads_waiting() {
        use chain_node::sm::mempool::Dropped;
        use chain_tx::codes::{self, Reject};
        let priced_out = Dropped::Inadmissible(Reject::header(codes::FEE_UNCOVERED, 13));
        let short = Dropped::Inadmissible(Reject::new(codes::FEE_UNCOVERED));
        for (why, code, words) in [
            (priced_out, "0x0305", "Fees rose past the most it was signed for before a block took it."),
            (short, "0x0305", "The wallet no longer held enough for it and its fee before a block took it."),
            (Dropped::Expired, "0x0303", "No block took it within its hour."),
        ] {
            let rig = make_rig(1_000 * E, taken);
            let api = rig.api.clone().with_own(pool_says(Some(why)));
            let d = send(&api, E).unwrap();
            let t = api.transfer(&d.tx_id).unwrap();
            assert_eq!(t.state, TransferState::WaitingForBlock, "{why:?}");
            let e = t.error.expect("why it was let go");
            assert_eq!((e.code.as_str(), e.words.as_str()), (code, words), "{why:?}");
            let listed = api.transfers(None, 20).unwrap().transfers;
            assert_eq!(listed[0].error.as_ref().map(|e| e.code.as_str()), Some(code), "the list says it too");
            let mut r = (**rig.read.lock().unwrap()).clone();
            r.finalized.time_ms = d.expires;
            *rig.read.lock().unwrap() = Arc::new(r);
            let t = api.transfer(&d.tx_id).unwrap();
            assert_eq!((t.state, t.error), (TransferState::Expired, None), "the chain's time ends it");
        }
        let nonce = Dropped::Inadmissible(Reject::new(codes::NONCE));
        for why in [Dropped::Evicted, Dropped::Replaced, Dropped::NextPassed, Dropped::OutsideWindow, nonce] {
            let rig = make_rig(1_000 * E, taken);
            let api = rig.api.clone().with_own(pool_says(Some(why)));
            let d = send(&api, E).unwrap();
            let t = api.transfer(&d.tx_id).unwrap();
            assert_eq!((t.state, t.error), (TransferState::WaitingForBlock, None), "{why:?}: may still land");
        }
        // The pool answers once, then doesn't: the words stay.
        let rig = make_rig(1_000 * E, taken);
        let answers = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let says = pool_says(Some(priced_out));
        let on = answers.clone();
        let flaky: crate::OwnFn = Arc::new(move |ids, reply| on.load(Ordering::SeqCst) && says(ids, reply));
        let api = rig.api.clone().with_own(flaky);
        let d = send(&api, E).unwrap();
        assert!(api.transfer(&d.tx_id).unwrap().error.is_some());
        answers.store(false, Ordering::SeqCst);
        assert_eq!(api.transfer(&d.tx_id).unwrap().error.map(|e| e.code), Some("0x0305".into()), "the last answer");
    }

    /// M1: the status never steps back from an end. This node's clock past
    /// the expiry ends nothing; the chain's time does. A drop then a block
    /// reads waiting, then in a block, never refused. A head move that
    /// takes the block away puts it back to waiting (API-SAMPLES 4).
    #[test]
    fn the_status_follows_the_chains_time_and_never_steps_back() {
        use chain_node::sm::mempool::Dropped;
        let rig = make_rig(1_000 * E, taken);
        let api = rig.api.clone().with_own(pool_says(Some(Dropped::Replaced)));
        let d = send(&api, E).unwrap();
        let set = |f: &dyn Fn(&mut ChainRead)| {
            let mut r = (**rig.read.lock().unwrap()).clone();
            f(&mut r);
            *rig.read.lock().unwrap() = Arc::new(r);
        };
        set(&|r| r.at_ms += 2 * 3_600_000);
        assert_eq!(api.transfer(&d.tx_id).unwrap().state, TransferState::WaitingForBlock, "the wall clock past it");
        land(&rig, &d, E, 3, 1_000 * E - E - E / 4);
        assert_eq!(api.transfer(&d.tx_id).unwrap().state, TransferState::InBlock, "it landed");
        set(&|r| {
            r.above_final.remove(&b32(3));
        });
        assert_eq!(api.transfer(&d.tx_id).unwrap().state, TransferState::WaitingForBlock, "a head move took it");
        set(&|r| r.finalized.time_ms = d.expires);
        assert_eq!(api.transfer(&d.tx_id).unwrap().state, TransferState::Expired, "the chain's time passed it");
    }

    /// L8: a transfer whose submit timed out after the pool took it, now in
    /// a block, answers as sent on a retry and sends nothing again.
    #[test]
    fn a_retry_of_a_transfer_already_in_a_block_answers_as_sent() {
        let rig = make_rig(1_000 * E, taken);
        let d = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(E))).unwrap();
        land(&rig, &d, E, 2, 1_000 * E - E - E / 4);
        let s = rig.api.submit_transfer(SignedDraft {
            draft_id: d.draft_id,
            signature: sign(&d.tx_id, &wallet()),
            proof: None,
        });
        assert_eq!(s.map(|s| s.id), Ok(d.tx_id));
        assert_eq!(rig.calls.load(Ordering::SeqCst), 0, "not sent again");
    }

    /// M2: a restart keeps what own.log holds. A new run's routes, with an
    /// empty book, take back the transfer sent before: it is listed
    /// waiting, it claims its amount and most fee, and the next draft takes
    /// the nonce after it, never its own again. Another wallet's own
    /// transaction isn't this account's.
    #[test]
    fn a_restart_takes_back_the_transfers_own_log_holds() {
        use chain_node::shell::{OwnState, OwnTx};
        let before = make_rig(20 * E, taken);
        let first = send(&before.api, 5 * E).unwrap();
        let bytes = before.sent.lock().unwrap()[0].clone();
        let tx_id = node_api::hex::parse32(&first.tx_id).unwrap();
        let held = OwnTx { tx_id, bytes, sent_ms: 7, state: OwnState::Held };
        let mut other = held.clone();
        other.tx_id = [0x55; 32];
        other.bytes = vec![1, 2, 3];
        let log = vec![held, other];
        let after = make_rig(20 * E, taken);
        let api = after.api.clone().with_own_all(Arc::new(move |reply: crate::OwnAllReply| {
            reply(log.clone());
            true
        }));
        let l = api.transfers(None, 20).unwrap();
        assert_eq!(l.transfers.len(), 1, "the wallet's transfer, once");
        assert_eq!(
            (l.transfers[0].id.clone(), l.transfers[0].state),
            (first.tx_id.clone(), TransferState::WaitingForBlock)
        );
        assert_eq!(l.transfers[0].time, 7, "sent when own.log says");
        let next = api.draft_transfer(TransferDraftRequest::new(to(), Amount(E))).unwrap();
        assert_eq!(next.typed_data["message"]["header"]["nonce"], "1", "never the nonce still out");
        let over = api.draft_transfer(TransferDraftRequest::new(to(), Amount(15 * E)));
        assert!(matches!(over, Err(ChainApiError::Refused(r)) if r.code == "0x1007"), "it still claims");
    }

    /// Until the pool answers for own.log, the send book may lack a
    /// transfer this computer sent: one it doesn't hold reads 503 on
    /// /transfers/{id} and /chain/tx/{id}, never 404, which a page could
    /// take for "never sent". Once the book is taken back, the sent one
    /// reads waiting and one nobody sent 404 again.
    #[test]
    fn before_the_send_book_is_taken_back_a_transfer_it_lacks_is_unavailable() {
        use chain_node::shell::{OwnState, OwnTx};
        use std::sync::atomic::AtomicBool;
        let before = make_rig(20 * E, taken);
        let first = send(&before.api, 5 * E).unwrap();
        let bytes = before.sent.lock().unwrap()[0].clone();
        let tx_id = node_api::hex::parse32(&first.tx_id).unwrap();
        let log = vec![OwnTx { tx_id, bytes, sent_ms: 7, state: OwnState::Held }];
        let after = make_rig(20 * E, taken);
        let answers = Arc::new(AtomicBool::new(false));
        let pool = answers.clone();
        let api = after.api.clone().with_own_all(Arc::new(move |reply: crate::OwnAllReply| {
            if !pool.load(Ordering::SeqCst) {
                return false;
            }
            reply(log.clone());
            true
        }));
        let nobody = h32(&[0x77; 32]);
        for id in [&first.tx_id, &nobody] {
            assert_eq!(api.transfer(id).map(|t| t.id), Err(ChainApiError::Unavailable), "{id}");
            assert!(matches!(api.tx(id), Err(ChainApiError::Unavailable)), "{id}");
        }
        answers.store(true, Ordering::SeqCst);
        assert_eq!(api.transfer(&first.tx_id).map(|t| t.state), Ok(TransferState::WaitingForBlock));
        assert!(api.tx(&first.tx_id).is_ok());
        assert_eq!(api.transfer(&nobody).map(|t| t.id), Err(ChainApiError::NotFound));
        assert!(matches!(api.tx(&nobody), Err(ChainApiError::NotFound)));
        // Without own.log wired, nothing is taken back: 404 at once.
        assert_eq!(after.api.transfer(&nobody).map(|t| t.id), Err(ChainApiError::NotFound));
        assert!(matches!(after.api.tx(&nobody), Err(ChainApiError::NotFound)));
    }

    /// Without a wallet of this computer's in the read, own.log is never
    /// taken back (there is no wallet to take it back for), so the book
    /// can't be "not ready yet": a transfer it lacks reads 404, ask after
    /// ask, never a 503 that would last for ever. So with no own account at
    /// all.
    #[test]
    fn without_an_own_wallet_a_transfer_the_book_lacks_is_404_never_a_lasting_503() {
        let rig = make_rig(20 * E, taken);
        let asked = Arc::new(AtomicUsize::new(0));
        let n = asked.clone();
        let api = rig.api.clone().with_own_all(Arc::new(move |_reply: crate::OwnAllReply| {
            n.fetch_add(1, Ordering::SeqCst);
            false
        }));
        let nobody = h32(&[0x78; 32]);
        let set = |f: &dyn Fn(&mut chain_node::read::ChainRead)| {
            let mut r = (**rig.read.lock().unwrap()).clone();
            f(&mut r);
            *rig.read.lock().unwrap() = Arc::new(r);
        };
        set(&|r| r.accounts[0].address = None);
        for _ in 0..3 {
            assert_eq!(api.transfer(&nobody).map(|t| t.id), Err(ChainApiError::NotFound));
            assert!(matches!(api.tx(&nobody), Err(ChainApiError::NotFound)));
        }
        set(&|r| r.accounts.clear());
        assert_eq!(api.transfer(&nobody).map(|t| t.id), Err(ChainApiError::NotFound));
        assert!(matches!(api.tx(&nobody), Err(ChainApiError::NotFound)));
        assert_eq!(asked.load(Ordering::SeqCst), 0, "no wallet: the pool is never asked for own.log");
    }

    // ------------------------------------------------------- the second review's nonce cases

    /// A pool that holds each own transaction but those in `dropped`,
    /// which it evicted.
    fn pool_dropping(dropped: Arc<Mutex<Vec<B32>>>) -> crate::OwnFn {
        use chain_node::read::ports::OwnStates;
        use chain_node::shell::{OwnState, OwnTx};
        use chain_node::sm::mempool::Dropped;
        Arc::new(move |ids: Vec<B32>, reply: OwnStates| {
            let gone = dropped.lock().unwrap().clone();
            let st = |id: &B32| {
                if gone.contains(id) {
                    OwnState::Dropped { why: Dropped::Replaced, at_ms: 1 }
                } else {
                    OwnState::Held
                }
            };
            reply(ids.iter().map(|id| Some(OwnTx { tx_id: *id, bytes: vec![], sent_ms: 0, state: st(id) })).collect());
            true
        })
    }

    /// The read `ms` later: a draft made then is another transaction.
    fn later(rig: &Rig, ms: u64) {
        let mut r = (**rig.read.lock().unwrap()).clone();
        r.at_ms += ms;
        *rig.read.lock().unwrap() = Arc::new(r);
    }

    fn id_of(d: &node_api::chain::TransferDraft) -> B32 {
        node_api::hex::parse32(&d.tx_id).unwrap()
    }

    fn nonce_of(d: &node_api::chain::TransferDraft) -> serde_json::Value {
        d.typed_data["message"]["header"]["nonce"].clone()
    }

    fn draft_to(api: &EngineChainApi, to: u8, amount: u128) -> node_api::chain::TransferDraft {
        api.draft_transfer(TransferDraftRequest::new(h(&[to; 20]), Amount(amount))).unwrap()
    }

    // Book accounting only. No bytes or signature go to a pool.
    fn pending_reply(api: &EngineChainApi, d: &node_api::chain::TransferDraft, notify: OwnReply) -> OwnReply {
        let sent = crate::send::ToSend {
            draft_id: d.draft_id.clone(),
            tx_id: id_of(d),
            bytes: Vec::new(),
            signature: Vec::new(),
        };
        api.books.begin_write().unwrap().reply(sent, T0 + 1_000_000, notify)
    }

    #[test]
    fn a_late_pool_answer_records_before_releasing_the_wallet() {
        let rig = make_rig(20 * E, taken);
        let d = draft_to(&rig.api, 0x91, 5 * E);
        let api = rig.api.clone();
        let books = api.books.clone();
        let id = id_of(&d);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let notify: OwnReply = Box::new(move |v| {
            let _write = books.begin_write().expect("released before notification");
            assert_eq!(books.nonce_of(&id), Some(0));
            let _ = tx.send(v);
        });
        let reply = pending_reply(&rig.api, &d, notify);
        drop(rx);
        assert!(matches!(api.books.begin_write(), Err(ChainApiError::Unavailable)));
        let req = || TransferDraftRequest::new(to(), Amount(15 * E));
        assert!(matches!(api.draft_transfer(req()), Err(ChainApiError::Unavailable)));
        assert!(api.books.sent_ids().is_empty());
        reply(Some(Ok(Added { tx_id: id, eligible_ms: 0 })));
        assert_eq!(nonce_of(&draft_to(&api, 0x92, E)), "1");
        assert!(matches!(api.draft_transfer(req()), Err(ChainApiError::Refused(r)) if r.code == "0x1007"));
    }

    #[test]
    fn an_unaccepted_write_leaves_the_nonce_and_balance_free() {
        let rig = make_rig(20 * E, taken);
        let d = draft_to(&rig.api, 0x91, 5 * E);
        let pending = || pending_reply(&rig.api, &d, Box::new(|_| {}));
        drop(pending());
        pending()(None);
        pending()(Some(Err(Refused::new(Reject::header(0x0305, 13)))));
        assert!(rig.api.books.sent_ids().is_empty());
        assert_eq!(nonce_of(&draft_to(&rig.api, 0x92, 15 * E)), "0");
    }

    fn submit(
        api: &EngineChainApi,
        d: &node_api::chain::TransferDraft,
    ) -> Result<node_api::chain::Submitted, ChainApiError> {
        api.submit_transfer(SignedDraft {
            draft_id: d.draft_id.clone(),
            signature: sign(&d.tx_id, &wallet()),
            proof: None,
        })
    }

    /// M-a, the review's probe A: hold 20 and send 5; the pool evicts it.
    /// A resend at the same nonce lands, so the head holds 14.75 and its
    /// next nonce is 1. A send of 10 (10.7902 with its most fee) is then
    /// accepted: the evicted transfer, below the head's next nonce, can't
    /// land and claims nothing. Before the fix it claimed 5.79 until it
    /// expired, and the send was refused 0x1007.
    #[test]
    fn a_dropped_transfer_a_resend_overtook_claims_nothing() {
        let rig = make_rig(20 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let first = send(&api, 5 * E).unwrap();
        dropped.lock().unwrap().push(id_of(&first));
        later(&rig, 1_000);
        let again = draft_to(&api, 0x91, 5 * E);
        assert_eq!((nonce_of(&again), again.replaces.clone()), ("0".into(), None), "a resend, its nonce, no notice");
        submit(&api, &again).unwrap();
        land(&rig, &again, 5 * E, 2, 20 * E - 5 * E - E / 4);
        let ten = send(&api, 10 * E).expect("the evicted transfer claims nothing");
        assert_eq!(nonce_of(&ten), "1");
    }

    /// M-b, the review's probe B: send 100; the pool evicts it, and holds
    /// its resend at nonce 0. A payment of 7 then drafts at nonce 1, past
    /// the held one, and is sent. Before the fix it drafted at nonce 0,
    /// and every submit was draft_expired until the resend landed.
    #[test]
    fn a_new_payment_never_drafts_on_a_held_nonce() {
        let rig = make_rig(1_000 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let first = send(&api, 100 * E).unwrap();
        dropped.lock().unwrap().push(id_of(&first));
        later(&rig, 1_000);
        let resend = send(&api, 100 * E).unwrap();
        assert_ne!(resend.tx_id, first.tx_id, "another transaction");
        assert_eq!(nonce_of(&resend), "0");
        let seven = draft_to(&api, 0x92, 7 * E);
        assert_eq!((nonce_of(&seven), seven.replaces.clone()), ("1".into(), None));
        assert!(submit(&api, &seven).is_ok(), "sent, not draft_expired");
    }

    /// M-b's gap: S1 at nonce 0 and S2 at nonce 1 are sent; the pool
    /// drops S1, and the chain's time passes its expiry while S2's is
    /// ahead. The next draft takes nonce 0, which nothing holds, so it and
    /// S2 can both land. Before the fix it took 2, and both waited behind
    /// the gap until S2 expired.
    #[test]
    fn a_draft_fills_the_nonce_an_expiry_left_free() {
        let rig = make_rig(1_000 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let set = |f: &dyn Fn(&mut ChainRead)| {
            let mut r = (**rig.read.lock().unwrap()).clone();
            f(&mut r);
            *rig.read.lock().unwrap() = Arc::new(r);
        };
        let s1 = send(&api, 5 * E).unwrap();
        set(&|r| r.at_ms += 1_800_000);
        let s2 = send(&api, 6 * E).unwrap();
        assert_eq!((nonce_of(&s1), nonce_of(&s2)), ("0".into(), "1".into()));
        dropped.lock().unwrap().push(id_of(&s1));
        set(&|r| r.finalized.time_ms = s1.expires);
        assert!(s1.expires < s2.expires);
        let next = draft_to(&api, 0x92, 7 * E);
        assert_eq!((nonce_of(&next), next.replaces.clone()), ("0".into(), None), "the free nonce, nothing replaced");
        assert!(submit(&api, &next).is_ok());
        assert_eq!(api.transfer(&s1.tx_id).unwrap().state, TransferState::Expired);
    }

    /// M-c, the lane's ruling: a new payment that takes the nonce of a
    /// transfer the pool let go of names it, since only one of the two can
    /// land; a resend of the same transfer (the same recipient and amount)
    /// doesn't. Drafting the same payment again names the same transfer.
    #[test]
    fn a_new_payment_on_a_dropped_transfers_nonce_says_which_it_replaces() {
        let rig = make_rig(1_000 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let first = send(&api, 5 * E).unwrap();
        dropped.lock().unwrap().push(id_of(&first));
        let other = draft_to(&api, 0x92, 7 * E);
        let named = node_api::chain::Replaces { tx_id: first.tx_id.clone(), to: to(), amount: Amount(5 * E) };
        assert_eq!((nonce_of(&other), other.replaces.clone()), ("0".into(), Some(named.clone())));
        assert_eq!(draft_to(&api, 0x92, 7 * E).replaces, Some(named), "the same earlier transfer each time");
        assert_eq!(draft_to(&api, 0x91, 5 * E).replaces, None, "a resend");
        assert_eq!(draft_to(&api, 0x91, 4 * E).replaces.map(|r| r.tx_id), Some(first.tx_id.clone()), "not the same");
        assert!(submit(&api, &other).is_ok());
        let json = serde_json::to_value(&other).unwrap();
        assert_eq!(json["replaces"]["amount"], "5000000000000000000");
        let free = serde_json::to_value(draft_to(&api, 0x92, E)).unwrap();
        assert!(free["replaces"].is_null() && free.as_object().unwrap().contains_key("replaces"), "always present");
    }

    /// L-b: once the finalized state used a transfer's nonce and no block
    /// of the read's chain holds it, it can never land: it reads replaced,
    /// ending there, with no fee and no error, and claims nothing. Used
    /// only at the head, it still waits, since the head can move.
    #[test]
    fn a_transfer_whose_nonce_a_final_block_used_reads_replaced() {
        let rig = make_rig(20 * E, taken);
        let first = send(&rig.api, 5 * E).unwrap();
        let set = |f: &dyn Fn(&mut ChainRead)| {
            let mut r = (**rig.read.lock().unwrap()).clone();
            f(&mut r);
            *rig.read.lock().unwrap() = Arc::new(r);
        };
        set(&|r| r.accounts[0].next_nonce = 1);
        let t = rig.api.transfer(&first.tx_id).unwrap();
        assert_eq!(t.state, TransferState::WaitingForBlock, "used at the head only");
        set(&|r| r.accounts[0].final_next_nonce = 1);
        let t = rig.api.transfer(&first.tx_id).unwrap();
        assert_eq!((t.state, t.fee, t.error), (TransferState::Replaced, None, None));
        set(&|r| r.finalized.time_ms = first.expires);
        assert_eq!(rig.api.transfer(&first.tx_id).unwrap().state, TransferState::Replaced, "it stays replaced");
        assert_eq!(nonce_of(&send(&rig.api, 19 * E).unwrap()), "1", "it claims nothing");
    }

    /// L-a4: a draft of the same transfer as one still waiting on another
    /// nonce names it, since both can go through: one the pool holds, and
    /// any when the pool's records can't be read, as every transfer then
    /// counts as held. A resend on a dropped transfer's own nonce names
    /// none: only one of the two lands.
    #[test]
    fn the_same_transfer_still_waiting_is_named() {
        let named = |d: &node_api::chain::TransferDraft| node_api::chain::Replaces {
            tx_id: d.tx_id.clone(),
            to: to(),
            amount: Amount(5 * E),
        };
        // The pool holds the first.
        let rig = make_rig(1_000 * E, taken);
        let held = rig.api.clone().with_own(pool_says(None));
        let first = send(&held, 5 * E).unwrap();
        let again = draft_to(&held, 0x91, 5 * E);
        assert_eq!((nonce_of(&again), again.duplicate_of.clone()), ("1".into(), Some(named(&first))));
        assert_eq!(again.replaces, None);
        assert_eq!(draft_to(&held, 0x91, 6 * E).duplicate_of, None, "another amount");
        assert_eq!(draft_to(&held, 0x92, 5 * E).duplicate_of, None, "another recipient");
        // The pool's records can't be read: the first counts as held.
        let rig = make_rig(1_000 * E, taken);
        let first = send(&rig.api, 5 * E).unwrap();
        let again = draft_to(&rig.api, 0x91, 5 * E);
        assert_eq!((nonce_of(&again), again.duplicate_of), ("1".into(), Some(named(&first))));
        // Dropped, and resent on its own nonce: neither notice.
        let rig = make_rig(1_000 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let first = send(&api, 5 * E).unwrap();
        dropped.lock().unwrap().push(id_of(&first));
        let resend = draft_to(&api, 0x91, 5 * E);
        assert_eq!((nonce_of(&resend), resend.replaces, resend.duplicate_of), ("0".into(), None, None));
    }

    /// L-a4 with M-c (the review's case): the same transfer held on nonce
    /// 0 and another, to someone else, the pool let go of on nonce 1, which
    /// the new draft takes. It names both: the held one it may pay twice,
    /// and the dropped one it may cancel.
    #[test]
    fn a_draft_names_both_a_duplicate_and_a_replaced_transfer() {
        let rig = make_rig(1_000 * E, taken);
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let api = rig.api.clone().with_own(pool_dropping(dropped.clone()));
        let same = send(&api, 5 * E).unwrap();
        later(&rig, 1_000);
        let other = draft_to(&api, 0x92, 7 * E);
        submit(&api, &other).unwrap();
        dropped.lock().unwrap().push(id_of(&other));
        let d = draft_to(&api, 0x91, 5 * E);
        assert_eq!(nonce_of(&d), "1", "the dropped one's nonce");
        assert_eq!(d.duplicate_of.map(|x| x.tx_id), Some(same.tx_id));
        assert_eq!(d.replaces.map(|x| x.tx_id), Some(other.tx_id.clone()), "both");
        // Without the duplicate, the same nonce names the dropped one.
        assert_eq!(draft_to(&api, 0x91, 4 * E).replaces.map(|x| x.tx_id), Some(other.tx_id));
    }

    /// L-a2: with the index poisoned, a transfer the finalized state's nonce
    /// passed may have landed after the failed write, its row missing: it
    /// reads waiting, never replaced.
    #[test]
    fn a_poisoned_index_shows_no_transfer_replaced() {
        let rig = make_rig(20 * E, taken);
        let first = send(&rig.api, 5 * E).unwrap();
        let mut r = (**rig.read.lock().unwrap()).clone();
        r.accounts[0].next_nonce = 1;
        r.accounts[0].final_next_nonce = 1;
        *rig.read.lock().unwrap() = Arc::new(r.clone());
        assert_eq!(rig.api.transfer(&first.tx_id).unwrap().state, TransferState::Replaced, "a sound index");
        r.index.write().unwrap().poison();
        assert_eq!(rig.api.transfer(&first.tx_id).unwrap().state, TransferState::WaitingForBlock);
    }

    /// L-a: with own.log wired, draft and submit answer 503 until the pool
    /// has handed the book back, never drafting on an empty book; then
    /// they go on.
    #[test]
    fn no_draft_before_the_book_is_restored() {
        let rig = make_rig(20 * E, taken);
        let answers = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let a2 = answers.clone();
        let api = rig.api.clone().with_own_all(Arc::new(move |reply: crate::OwnAllReply| {
            if !a2.load(Ordering::SeqCst) {
                return false;
            }
            reply(Vec::new());
            true
        }));
        let req = || TransferDraftRequest::new(to(), Amount(E));
        assert_eq!(api.draft_transfer(req()).map(|_| ()), Err(ChainApiError::Unavailable));
        let sub = SignedDraft { draft_id: "d-0".into(), signature: h(&[0; 65]), proof: None };
        assert_eq!(api.submit_transfer(sub).map(|_| ()), Err(ChainApiError::Unavailable));
        answers.store(true, Ordering::SeqCst);
        assert!(api.draft_transfer(req()).is_ok(), "once the pool has answered");
    }

    // ------------------------------------------------- fee mode 1 on Send

    const ALLOWANCE: B32 = [0x77; 32];
    const SPONSOR: [u8; 20] = [0x5b; 20];

    /// The schedule with sponsorship open (P61 "Fee sponsors: rule version
    /// 11", `chain_tx::sponsor::opened`, as chain-block's tests run it).
    fn sponsored_sched() -> Schedule {
        sched().map_rule_sets(|r| chain_tx::sponsor::opened(r.clone(), true))
    }

    /// A head state holding allowance `id` for the test wallet's transfers,
    /// with `flags` and a per-action cap of `per_action`, holding 100.
    fn allowance(s: &mut State, id: &B32, ops: &[u16], flags: u8, per_action: u128) {
        let cur = chain_tx::ids::asset_fake6529();
        let al = chain_exec::typed::SponsorAllowance {
            sponsor: SPONSOR,
            asset_id: cur,
            beneficiaries: vec![chain_tx::wave_ops::Member {
                kind: chain_tx::sponsor::member::ADDRESS,
                value: wallet().key_id(),
            }],
            ops: ops.to_vec(),
            per_action_cap: per_action,
            per_beneficiary_cap: 0,
            total_cap: 100 * E,
            per_beneficiary_day_cap: 0,
            per_beneficiary_day_fail_cap: E,
            flags,
            expires_at: T0 + 30 * DAY_MS,
        };
        chain_exec::typed::put(s, &chain_state::keys::sponsor_allowance(id), &al).unwrap();
        chain_exec::money::credit(s, chain_state::keys::HolderKind::Escrow, id, &cur, 100 * E).unwrap();
    }

    fn mode1(id: &B32, amount: u128) -> TransferDraftRequest {
        paid(Some(1), Some(h32(id)), amount)
    }

    /// A transfer of `amount` to `to()` with `fee_mode` and `sponsor_ref`.
    fn paid(fee_mode: Option<u8>, sponsor_ref: Option<String>, amount: u128) -> TransferDraftRequest {
        TransferDraftRequest { fee_mode, sponsor_ref, ..TransferDraftRequest::new(to(), Amount(amount)) }
    }

    /// Whether `r` is the over-balance refusal: 0x1007, the amount with the
    /// fee at its highest past what the wallet holds.
    fn over_balance(r: &Result<node_api::chain::TransferDraft, ChainApiError>) -> bool {
        matches!(r, Err(ChainApiError::Refused(x)) if x.code == "0x1007" && x.words.contains("comes to more than"))
    }

    /// The refusal's code, or what came back instead.
    fn code_of(r: Result<node_api::chain::TransferDraft, ChainApiError>) -> String {
        match r {
            Err(ChainApiError::Refused(x)) => x.code,
            other => format!("{other:?}"),
        }
    }

    /// Send in fee mode 1: the allowance pays the fee, so a wallet holding
    /// just the amount drafts it; the draft names the allowance and its
    /// sponsor, its header carries fee mode 1 and the allowance, and signed
    /// it goes to the pool as that.
    #[test]
    fn send_in_fee_mode_1_drafts_with_the_amount_alone_and_submits() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], chain_tx::sponsor::flags::COVERS_FAILURES, 10 * E);
        let rig = make_rig_on(5 * E, taken, sponsored_sched(), head);
        // The wallet's own fee: more than it holds.
        let mine = rig.api.draft_transfer(TransferDraftRequest::new(to(), Amount(5 * E)));
        assert!(over_balance(&mine), "{mine:?}");
        let d = rig.api.draft_transfer(mode1(&ALLOWANCE, 5 * E)).unwrap();
        let s = d.sponsor.clone().expect("the allowance pays");
        assert_eq!((s.allowance_id, s.sponsor, s.pays_failure), (h32(&ALLOWANCE), h(&SPONSOR), true));
        let hd = &d.typed_data["message"]["header"];
        assert_eq!((&hd["feeMode"], &hd["sponsorRef"]), (&serde_json::json!(1), &serde_json::json!(h32(&ALLOWANCE))));
        let sig = sign(&d.tx_id, &wallet());
        let sent =
            rig.api.submit_transfer(SignedDraft { draft_id: d.draft_id.clone(), signature: sig, proof: None }).unwrap();
        assert_eq!(sent.id, d.tx_id);
        let bytes = rig.sent.lock().unwrap()[0].clone();
        let tx = SignedTx::decode(&bytes).unwrap();
        assert_eq!((tx.header.fee_mode, tx.header.sponsor_ref, tx.signatures.len()), (1, ALLOWANCE, 1));
    }

    /// `GET /chain`'s fee-mode-1 transfer figures are what a fee-mode-1
    /// draft carries: its maxWork and maxFee. Under a rule set without fee
    /// mode 1 the field is left out.
    #[test]
    fn the_chain_views_sponsored_transfer_figures_are_the_drafts() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], chain_tx::sponsor::flags::COVERS_FAILURES, 10 * E);
        let rig = make_rig_on(5 * E, taken, sponsored_sched(), head);
        let d = rig.api.draft_transfer(mode1(&ALLOWANCE, E)).unwrap();
        let hd = &d.typed_data["message"]["header"];
        let view = rig.api.chain();
        let s = view.fees.transfer_sponsored.expect("fee mode 1 is open");
        assert_eq!(hd["maxWork"], serde_json::json!(s.max_work.to_string()));
        assert_eq!((hd["maxFee"].as_str(), d.fee.most), (Some(s.most.0.to_string().as_str()), s.most));
        assert!(s.max_work > view.fees.transfer_max_work, "the sponsor's work on top");
        let plain = make_rig_on(5 * E, taken, sched(), State::new());
        let fees = plain.api.chain().fees;
        assert_eq!(fees.transfer_sponsored, None);
        assert!(serde_json::to_value(&fees).unwrap().get("transfer_sponsored").is_none());
    }

    /// A sent fee-mode-1 transfer whose allowance pays a failure too claims
    /// only its amount of the wallet's balance, as its draft and submit
    /// did: the next draft may take the rest, and not a unit more.
    #[test]
    fn a_sent_fee_mode_1_transfer_claims_only_its_amount() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], chain_tx::sponsor::flags::COVERS_FAILURES, 10 * E);
        let rig = make_rig_on(5 * E, taken, sponsored_sched(), head);
        let d = rig.api.draft_transfer(mode1(&ALLOWANCE, 2 * E)).unwrap();
        let sig = sign(&d.tx_id, &wallet());
        rig.api.submit_transfer(SignedDraft { draft_id: d.draft_id.clone(), signature: sig, proof: None }).unwrap();
        let rest = rig.api.draft_transfer(mode1(&ALLOWANCE, 3 * E));
        assert!(rest.is_ok(), "{rest:?}");
        let over = rig.api.draft_transfer(mode1(&ALLOWANCE, 3 * E + 1));
        assert!(over_balance(&over), "{over:?}");
        // Its words leave the fee out: the sponsorship pays it.
        let words = match over {
            Err(ChainApiError::Refused(x)) => x.words,
            other => panic!("{other:?}"),
        };
        assert!(words.contains("The sponsorship pays its fee") && !words.contains("highest"), "{words}");
    }

    /// At the submit, a fee-mode-1 transfer whose allowance pays a failure
    /// too, which the wallet no longer covers, is refused with words that
    /// leave the fee out: the sponsorship pays it.
    #[test]
    fn a_fee_sponsored_transfer_no_longer_covered_leaves_the_fee_out() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], chain_tx::sponsor::flags::COVERS_FAILURES, 10 * E);
        let rig = make_rig_on(5 * E, taken, sponsored_sched(), head);
        let d = rig.api.draft_transfer(mode1(&ALLOWANCE, 3 * E)).unwrap();
        // The wallet now holds less than the amount.
        let mut r = (**rig.read.lock().unwrap()).clone();
        r.accounts = vec![holder(E)];
        *rig.read.lock().unwrap() = Arc::new(r);
        let sig = sign(&d.tx_id, &wallet());
        match rig.api.submit_transfer(SignedDraft { draft_id: d.draft_id.clone(), signature: sig, proof: None }) {
            Err(ChainApiError::Refused(x)) => {
                let words = "The wallet no longer holds enough for this transfer. The sponsorship pays its fee. \
                             Nothing was sent.";
                assert_eq!((x.code.as_str(), x.words.as_str()), ("0x1007", words));
            }
            other => panic!("refused 0x1007: {other:?}"),
        }
        assert!(rig.sent.lock().unwrap().is_empty(), "nothing went to the pool");
    }

    /// Each of step 9's sponsor refusals before anything is signed, and the
    /// request's own form.
    #[test]
    fn send_in_fee_mode_1_is_refused_as_step_9_would() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let covers = chain_tx::sponsor::flags::COVERS_FAILURES;
        let (other_op, tiny, no_failures) = ([0x78; 32], [0x79; 32], [0x7a; 32]);
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], covers, 10 * E);
        allowance(&mut head, &other_op, &[chain_tx::ops::code::RATING_SET], covers, 10 * E);
        allowance(&mut head, &tiny, &[bt], covers, 1);
        allowance(&mut head, &no_failures, &[bt], 0, 10 * E);
        let rig = make_rig_on(1_000 * E, taken, sponsored_sched(), head);
        assert_eq!(code_of(rig.api.draft_transfer(mode1(&[0x70; 32], E))), "0x0306", "never set");
        assert_eq!(code_of(rig.api.draft_transfer(mode1(&other_op, E))), "0x0308", "not this operation");
        assert_eq!(code_of(rig.api.draft_transfer(mode1(&tiny, E))), "0x0307", "a cap");
        // It doesn't pay a failure, and the wallet's balance in the head's
        // state, which would, is empty.
        assert_eq!(code_of(rig.api.draft_transfer(mode1(&no_failures, E))), "0x0305", "the second payer");
        // A rule set that doesn't open fee mode 1: step 5.
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], covers, 10 * E);
        let closed = make_rig_on(1_000 * E, taken, sched(), head);
        match closed.api.draft_transfer(mode1(&ALLOWANCE, E)) {
            Err(ChainApiError::Refused(x)) => {
                let words = "The chain doesn't take sponsored fees yet.";
                assert_eq!((x.code.as_str(), x.words.as_str()), ("0x0309", words));
            }
            other => panic!("refused 0x0309: {other:?}"),
        }
        // The request's form.
        let forms = [
            (Some(1), None),
            (Some(1), Some("0x12".to_string())),
            (Some(2), Some(h(&SPONSOR))),
            (None, Some(h32(&ALLOWANCE))),
            (Some(4), None),
        ];
        for (m, r) in forms {
            let got = rig.api.draft_transfer(paid(m, r.clone(), E));
            assert!(matches!(got, Err(ChainApiError::BadRequest(_))), "{m:?} {r:?}: {got:?}");
        }
    }

    /// An allowance that doesn't pay a failure leaves the fee to the wallet
    /// should the transfer fail: the draft says so, and the wallet must
    /// cover the amount and the fee.
    #[test]
    fn send_in_fee_mode_1_without_failures_needs_the_fee_from_the_wallet() {
        let bt = chain_tx::ops::code::BALANCE_TRANSFER;
        let mut head = State::new();
        allowance(&mut head, &ALLOWANCE, &[bt], 0, 10 * E);
        let w = chain_tx::hash::address_word(&wallet().address());
        let cur = chain_tx::ids::asset_fake6529();
        chain_exec::money::credit(&mut head, chain_state::keys::HolderKind::Address, &w, &cur, 10 * E).unwrap();
        let rich = make_rig_on(10 * E, taken, sponsored_sched(), head.fork());
        let d = rich.api.draft_transfer(mode1(&ALLOWANCE, E)).unwrap();
        assert!(!d.sponsor.expect("the allowance pays").pays_failure);
        let just_the_amount = make_rig_on(E, taken, sponsored_sched(), head);
        let got = just_the_amount.api.draft_transfer(mode1(&ALLOWANCE, E));
        assert!(over_balance(&got), "{got:?}");
    }
}
