//! The network awards routes (network.rs) over hand-made reads: a settled
//! day's paid rows, blocks and votes, and the three routes agreeing; a
//! walk that paid several days at once; days from before the turns were
//! recorded; the read's chain; the open day; paging and the 404s.

use std::sync::{Arc, RwLock};

use chain_exec::consensus::votes::First;
use chain_exec::consensus::RosterEntry;
use chain_node::read::{ChainRead, DayRead, Point};
use chain_node::store::index::days::{RosterAt, TurnRows};
use chain_node::store::index::{Index, IndexBlock, Settled};
use chain_node::store::BlockInfo;
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use node_api::chain::{ChainApiError, ChainState, Coverage, Currency, DayState, NetworkDay};

use crate::chain::ChainInfo;
use crate::network;

const NID: B32 = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
const N0: u32 = 20_769;
/// T0 at noon: the first day has half its slots.
const T0: u64 = N0 as u64 * DAY_MS + DAY_MS / 2;
const E: u128 = 1_000_000_000_000_000_000;

fn b32(n: u8) -> B32 {
    [n; 32]
}

/// An address account: its first 12 bytes zero.
fn addr(n: u8) -> B32 {
    let mut a = [0; 32];
    a[12..].fill(n);
    a
}

fn sched() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
}

/// The first slot of day `day`.
fn first_slot(day: u32) -> u64 {
    (u64::from(day) * DAY_MS - T0) / 30_000
}

fn info() -> ChainInfo {
    ChainInfo {
        state: ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: b32(0x77),
        start_day: Some(N0),
        start_ms: Some(T0),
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

/// Four keys of three accounts, the same roster every day.
fn roster() -> Vec<RosterEntry> {
    [(0x61, 0xa1), (0x62, 0xa1), (0x63, 0xb2), (0x64, 0xc3)]
        .iter()
        .map(|&(k, a)| {
            let mut pubkey = [0u8; 48];
            pubkey[44..].copy_from_slice(&[k, 0xc0, 0xde, k]);
            RosterEntry { key_id: b32(k), pubkey, account: addr(a), weight: u64::from(k), first: false, active: true }
        })
        .collect()
}

/// Every day's roster the same list, each day's under its own root.
struct Rosters(Vec<RosterEntry>);

impl RosterAt for Rosters {
    fn at(&self, day: u32) -> Option<(B32, &[RosterEntry])> {
        Some((b32(0x70 + (day % 8) as u8), self.0.as_slice()))
    }
}

/// A block at `slot` by key `proposer`, carrying `votes` `(slot, key, w)`.
struct Made {
    block: IndexBlock,
    turn: Option<TurnRows>,
}

fn made(root: u8, height: u64, slot: u64, proposer: u8, votes: &[(u64, u8, u64)], turn: bool) -> Made {
    let s = sched();
    let day = u32::try_from(s.cycle_day(slot).unwrap()).unwrap();
    let key = |k: u8| roster().into_iter().find(|e| e.key_id == b32(k)).unwrap();
    // `index` and `weight`, the awards archive's (core's M3), are the key's
    // roster place and weight; the network read doesn't use them.
    let place = |k: u8| u32::try_from(roster().iter().position(|e| e.key_id == b32(k)).unwrap()).unwrap();
    let first: Vec<First> = votes
        .iter()
        .map(|&(vs, k, w)| First { slot: vs, key_id: b32(k), account: key(k).account, w, index: place(k), weight: w })
        .collect();
    let block = IndexBlock {
        root: b32(root),
        parent: b32(root.wrapping_sub(1)),
        slot,
        height,
        day,
        time_ms: s.slot_start_ms(slot).unwrap(),
        proposer_key: b32(proposer),
        proposer_account: key(proposer).account,
        txs: Vec::new(),
        settled: Vec::new(),
        fixes: Vec::new(),
        auth: Vec::new(),
        faults: Vec::new(),
        credits: Vec::new(),
        executed: true,
        extra: Default::default(),
    };
    let at = BlockInfo { root: b32(root), parent: b32(root.wrapping_sub(1)), slot, height, day };
    let turn = turn.then(|| TurnRows::of(&at, &key(proposer), &first, &s, &Rosters(roster())));
    Made { block, turn }
}

fn row(account: u8, key: u8, first: Option<u32>, cycle: u32, p: u128, v: u128, released: u128) -> Settled {
    Settled {
        account: addr(account),
        key_id: if key == 0 { [0; 32] } else { b32(key) },
        cycle,
        first,
        award: p + v,
        proposer_issued: p,
        voter_issued: v,
        proposer_returned: 0,
        voter_returned: 0,
        released,
        fees: 0,
        forfeited: 0,
        charged: 0,
        unvested: p + v,
        claimable_paid: 0,
    }
}

/// A read whose head is the last of `blocks`, the first `finals` of them
/// final, the day's settle finished through `finished`.
fn read(blocks: Vec<Made>, finals: usize, finished: u32) -> ChainRead {
    let mut ix = Index::in_memory_with_days();
    let roots: Vec<B32> = blocks.iter().map(|m| m.block.root).collect();
    let fin = blocks.get(finals.wrapping_sub(1)).map(|m| (m.block.height, m.block.slot, m.block.root));
    let head = blocks.last().map(|m| (m.block.height, m.block.slot, m.block.root)).unwrap();
    for m in blocks {
        ix.kept_turn(m.block, m.turn.as_ref()).unwrap();
    }
    ix.finalized(&roots[..finals], &[]).unwrap();
    let pt = |(height, slot, root): (u64, u64, B32)| Point { root, slot, height, time_ms: T0 + slot * 30_000 };
    let head = pt(head);
    let day = u32::try_from(head.time_ms / DAY_MS).unwrap();
    ChainRead {
        head,
        finalized: fin.map_or(Point::default(), pt),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: fin.map_or(Point::default(), pt),
        safe_epoch: 0,
        above_final: roots[finals..].iter().copied().collect(),
        base_fees: Vec::new(),
        schedule: Arc::new(sched()),
        own: Arc::new(Vec::new()),
        accounts: Vec::new(),
        day: Some(DayRead { day, finished_day: finished, ..DayRead::default() }),
        state_records: 0,
        index: Arc::new(RwLock::new(ix)),
        at_ms: head.time_ms,
        days: Default::default(),
    }
}

/// Day N0 + 1, settled on N0 + 2: three blocks with turns, one carrying a
/// vote for N0's last slot; N0 + 2's first block carries a vote for N0 + 1's
/// last slot and the settle's rows.
fn settled_chain(finals: usize) -> ChainRead {
    let d1 = first_slot(N0 + 1);
    let d2 = first_slot(N0 + 2);
    let mut settle = made(5, 5, d2 + 8, 0x64, &[(d2 - 1, 0x62, 0x62)], true);
    settle.block.settled = vec![
        row(0xa1, 0x61, Some(N0 + 1), N0 + 1, 30 * E, 20 * E, E),
        row(0xa1, 0x62, Some(N0 + 1), N0 + 1, 0, 9 * E, 0),
        row(0xa1, 0, Some(N0 + 1), N0 + 1, 0, 0, 2 * E),
        row(0xb2, 0x63, Some(N0 + 1), N0 + 1, 10 * E, 10 * E, 0),
    ];
    let blocks = vec![
        made(1, 1, d1 - 3, 0x61, &[], true),
        made(2, 2, d1, 0x61, &[(d1 - 1, 0x61, 0x61), (d1 - 1, 0x63, 0)], true),
        made(3, 3, d1 + 1, 0x61, &[(d1, 0x61, 0x61), (d1, 0x62, 0x62), (d1, 0x63, 0)], true),
        made(4, 4, d1 + 2, 0x63, &[(d1 + 1, 0x63, 0x63), (d1 + 1, 0x64, 7)], true),
        settle,
    ];
    read(blocks, finals, N0 + 1)
}

/// A ranked row: its key's first byte, blocks, votes and paid award.
type Ranked = (Option<u8>, Option<u32>, Option<u32>, u128);

fn ranked(d: &NetworkDay) -> Vec<Ranked> {
    d.keys
        .iter()
        .map(|k| {
            let id = k.key_id.as_ref().map(|h| u8::from_str_radix(&h[2..4], 16).unwrap());
            (id, k.blocks, k.votes, k.paid.as_ref().map_or(0, |p| p.award.total.0))
        })
        .collect()
}

/// A settled day: its paid figure is its rows summed, never recomputed;
/// each key's blocks and votes are its turns' (a vote for the day's last
/// slot from the next day's block counts, one for the day before's from
/// this day's block doesn't); the own bucket's row holds its release; and
/// the three routes agree.
#[test]
fn a_settled_day_reads_its_paid_rows_blocks_and_votes() {
    let r = settled_chain(5);
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d.state, d.final_), (DayState::Settled, true));
    assert_eq!((d.slots, d.blocks), (Some(2_880), Some(3)));
    let paid = d.paid.as_ref().unwrap();
    assert_eq!(paid.award.total.0, 79 * E, "the rows' awards summed");
    assert_eq!((paid.award.blocks_part.0, paid.award.votes_part.0, paid.released.0), (40 * E, 39 * E, 3 * E));
    assert_eq!(d.paid_for.map(|p| (p.first_day, p.last_day)), Some((Some(N0 + 1), N0 + 1)));
    assert_eq!(d.earners.map(|e| (e.accounts, e.keys)), Some((2, 3)));
    let settle = d.settle.unwrap();
    assert_eq!((settle.first_height, settle.last_height, settle.final_), (5, 5, true));
    assert_eq!((d.recorded.awards, d.recorded.blocks, d.recorded.votes), (Coverage::All, Coverage::All, Coverage::All));
    let v = d.votes.as_ref().unwrap();
    // d1's slots' votes: 0x61, 0x62 and 0x63 (w 0) for d1, 0x63 and 0x64 for
    // d1 + 1, and 0x62 for the day's last slot from the next day's block.
    assert_eq!((v.count, v.zero_weight, v.weight.0), (5, 1, 0x61 + 0x62 + 0x63 + 7 + 0x62));
    assert_eq!(
        ranked(&d),
        vec![
            (Some(0x61), Some(2), Some(1), 50 * E),
            (Some(0x63), Some(1), Some(1), 20 * E),
            (Some(0x62), Some(0), Some(2), 9 * E),
            (Some(0x64), Some(0), Some(1), 0),
            (None, None, None, 0),
        ],
        "ranked by award, then weight; the own bucket's row has no blocks or votes"
    );
    let k = &d.keys[0];
    assert_eq!(k.key_code.as_deref(), Some("61c0de61"));
    assert_eq!(k.account, format!("0x{}", "a1".repeat(20)));
    assert_eq!(k.vote_weight.unwrap().0, 0x61);
    assert_eq!(d.keys[1].votes_zero_weight, Some(1));
    let own = &d.keys[4];
    assert_eq!((own.key_id.as_deref(), own.paid.as_ref().unwrap().released.0), (None, 2 * E));
    assert_eq!((d.total_keys, d.next_after), (5, None));
    // Paging: two rows after the first.
    let page = network::day(&r, &info(), N0 + 1, 1, 2).unwrap();
    assert_eq!(page.keys.iter().map(|k| k.rank).collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(page.next_after, Some(3));
    // The list's row is the same day's figures.
    let list = network::days(&r, &info(), None, None, 30).unwrap();
    assert_eq!((list.first_day, list.head_day, list.next_to), (Some(N0), N0 + 2, None));
    assert_eq!(list.days.iter().map(|d| d.day).collect::<Vec<_>>(), vec![N0 + 2, N0 + 1, N0]);
    let row = &list.days[1];
    assert_eq!((row.paid.as_ref(), row.blocks, row.recorded.votes), (d.paid.as_ref(), Some(3), Coverage::All));
    assert_eq!((list.days[0].state, list.days[0].paid.as_ref()), (DayState::Open, None));
    // The blocks: each with its proposer and the votes it carried, the
    // day before's among them; the day's last vote rides in the next day's.
    let b = network::blocks(&r, &info(), N0 + 1, None, 60).unwrap();
    assert_eq!((b.recorded, b.not_recorded, b.rows.len()), (Coverage::All, Some(0), 3));
    assert_eq!(b.rows[0].votes.len(), 2);
    assert_eq!(b.rows[0].votes[0].slot, first_slot(N0 + 1) - 1, "a vote for the day before's last slot");
    assert_eq!(b.rows[0].proposer.key_code.as_deref(), Some("61c0de61"));
    assert!(b.rows.iter().all(|r| r.final_));
    let carried: usize = b.rows.iter().map(|r| r.votes.len()).sum();
    assert_eq!(carried, 7);
    let next = network::blocks(&r, &info(), N0 + 1, Some(b.rows[0].slot), 1).unwrap();
    assert_eq!((next.rows.len(), next.rows[0].slot, next.next_after_slot), (1, b.rows[1].slot, Some(b.rows[1].slot)));
    // `?proposer=`: the same answer with only that account's rows; with
    // none given, the answer is the unfiltered one, byte for byte; an
    // account with no block gets an empty list, not an error.
    let unfiltered = serde_json::to_string(&b).unwrap();
    let none = network::blocks_by(&r, &info(), N0 + 1, None, 60, None).unwrap();
    assert_eq!(serde_json::to_string(&none).unwrap(), unfiltered);
    let a1 = network::blocks_by(&r, &info(), N0 + 1, None, 60, Some(&addr(0xa1))).unwrap();
    let want: Vec<u64> = b
        .rows
        .iter()
        .filter(|x| x.proposer.account == Some(network::account_text(&addr(0xa1))))
        .map(|x| x.height)
        .collect();
    assert!(!want.is_empty() && want.len() < b.rows.len(), "{want:?}");
    assert_eq!(a1.rows.iter().map(|x| x.height).collect::<Vec<_>>(), want);
    assert_eq!((a1.blocks, a1.recorded, a1.not_recorded), (b.blocks, b.recorded, b.not_recorded), "the day's figures");
    let nobody = network::blocks_by(&r, &info(), N0 + 1, None, 60, Some(&addr(0xee))).unwrap();
    assert!(nobody.rows.is_empty() && nobody.next_after_slot.is_none());
}

/// The read's chain only: a turn above the read's finalized block counts
/// while the head descends from it, never after the read stops holding it;
/// a final block's mark counts at or below the read's finalized height.
#[test]
fn only_the_reads_chain_counts() {
    let mut r = settled_chain(2);
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d.blocks, d.recorded.blocks, d.final_), (Some(3), Coverage::All, false), "held above, not final");
    r.above_final.remove(&b32(4));
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!(d.blocks, Some(2), "block 4 is off the read's chain");
    assert_eq!(ranked(&d).iter().find(|k| k.0 == Some(0x63)).unwrap().1, Some(0));
    let b = network::blocks(&r, &info(), N0 + 1, None, 60).unwrap();
    assert_eq!(b.rows.iter().map(|r| r.height).collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(b.rows.iter().map(|r| r.final_).collect::<Vec<_>>(), vec![true, false]);
}

/// The blocks route's `safe` (rc.26): final rows, then the rows above the
/// read's finalized block up to its safe block, which is on the head's
/// chain; never a row the read's chain doesn't hold, at any height; and
/// with the safe block at the finalized one, as from a read with no
/// justified checkpoint above it, final rows only.
#[test]
fn a_rows_safe_mark_is_the_reads_safe_block_on_its_chain() {
    let mut r = settled_chain(2);
    let stage = |r: &ChainRead| -> Vec<(u64, bool, bool)> {
        network::blocks(r, &info(), N0 + 1, None, 60)
            .unwrap()
            .rows
            .iter()
            .map(|x| (x.height, x.final_, x.safe))
            .collect()
    };
    assert_eq!(stage(&r), vec![(2, true, true), (3, false, false), (4, false, false)], "safe at the finalized block");
    r.safe = Point { root: b32(3), slot: first_slot(N0 + 1) + 1, height: 3, time_ms: 0 };
    assert_eq!(stage(&r), vec![(2, true, true), (3, false, true), (4, false, false)]);
    // block 3 leaves the read's chain: at the safe block's height, not safe
    r.above_final.remove(&b32(3));
    assert_eq!(stage(&r), vec![(2, true, true), (4, false, false)]);
}

/// A walk that paid days N0 + 1 to N0 + 3 at once: on its last day with
/// `paid_for` the three days, on the earlier two not paid there, each
/// pointing at the last.
#[test]
fn a_lumped_walk_reads_on_its_last_day_and_marks_the_days_inside() {
    let mut walk = made(3, 3, first_slot(N0 + 4) + 8, 0x61, &[], true);
    walk.block.settled = vec![row(0xa1, 0x61, Some(N0 + 1), N0 + 3, 30 * E, 0, 0)];
    let r = read(
        vec![made(1, 1, first_slot(N0 + 1), 0x61, &[], true), made(2, 2, first_slot(N0 + 3), 0x62, &[], true), walk],
        3,
        N0 + 3,
    );
    let last = network::day(&r, &info(), N0 + 3, 0, 250).unwrap();
    assert_eq!(last.paid_for.map(|p| (p.first_day, p.last_day)), Some((Some(N0 + 1), N0 + 3)));
    assert_eq!(last.keys[0].paid_for.map(|p| p.first_day), Some(Some(N0 + 1)));
    for inside in [N0 + 1, N0 + 2] {
        let d = network::day(&r, &info(), inside, 0, 250).unwrap();
        assert_eq!((d.paid.as_ref(), d.paid_with.clone(), d.state), (None, vec![N0 + 3], DayState::Settled));
        assert!(d.keys.iter().all(|k| k.paid.is_none()));
    }
    let list = network::days(&r, &info(), Some(N0 + 1), Some(N0 + 3), 64).unwrap();
    assert_eq!(
        list.days.iter().map(|d| d.paid_with.clone()).collect::<Vec<_>>(),
        vec![vec![], vec![N0 + 3], vec![N0 + 3]]
    );
}

/// Days from before this release: settle rows of record version 1 have no
/// first day, and blocks with no turn show their counts as not recorded;
/// the day the turns start is part recorded.
#[test]
fn days_before_the_turns_read_as_not_recorded() {
    let d1 = first_slot(N0 + 1);
    let mut settle = made(3, 3, d1 + 8, 0x61, &[], false);
    settle.block.settled = vec![row(0xa1, 0x61, None, N0, 5 * E, 5 * E, 0)];
    let blocks = vec![
        made(1, 1, 3, 0x61, &[], false),
        made(2, 2, d1 + 2, 0x62, &[], false),
        settle,
        made(4, 4, d1 + 9, 0x61, &[(d1 + 8, 0x61, 0x61)], true),
    ];
    let r = read(blocks, 4, N0 + 1);
    let d0 = network::day(&r, &info(), N0, 0, 250).unwrap();
    assert_eq!((d0.recorded.blocks, d0.recorded.votes, d0.votes.as_ref()), (Coverage::None, Coverage::None, None));
    assert_eq!(d0.paid_for.map(|p| p.first_day), Some(None), "first day unknown");
    assert_eq!((d0.keys[0].blocks, d0.keys[0].votes), (None, None));
    assert_eq!(
        d0.keys[0].key_code.as_deref(),
        Some("61c0de61"),
        "from the next day's roster copy: an ID binds its key"
    );
    let d1 = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d1.blocks, d1.recorded.blocks), (Some(3), Coverage::Part), "one of three blocks recorded");
    let list = network::days(&r, &info(), None, None, 30).unwrap();
    let marks: Vec<Coverage> = list.days.iter().map(|d| d.recorded.votes).collect();
    assert_eq!(marks, vec![Coverage::Part, Coverage::None], "where the turns start");
    let b = network::blocks(&r, &info(), N0 + 1, None, 60).unwrap();
    assert_eq!((b.rows.len(), b.not_recorded, b.recorded), (1, Some(2), Coverage::Part));
}

/// The open day has no paid figure; a day off the chain is 404; the list
/// pages back by `next_to`; the first day has the slots from T0 on.
#[test]
fn the_open_day_paging_and_the_days_off_the_chain() {
    let r = settled_chain(5);
    let open = network::day(&r, &info(), N0 + 2, 0, 250).unwrap();
    assert_eq!((open.state, open.paid.as_ref(), open.final_), (DayState::Open, None, false));
    assert_eq!(ranked(&open).iter().find(|k| k.0 == Some(0x64)).unwrap().1, Some(1), "its block so far");
    for day in [N0 - 1, N0 + 3] {
        assert_eq!(network::day(&r, &info(), day, 0, 250).unwrap_err(), ChainApiError::NotFound);
        assert_eq!(network::blocks(&r, &info(), day, None, 60).unwrap_err(), ChainApiError::NotFound);
    }
    let page = network::days(&r, &info(), None, None, 2).unwrap();
    assert_eq!((page.days.len(), page.next_to), (2, Some(N0)));
    let rest = network::days(&r, &info(), None, page.next_to, 2).unwrap();
    assert_eq!((rest.days.iter().map(|d| d.day).collect::<Vec<_>>(), rest.next_to), (vec![N0], None));
    assert_eq!((rest.days[0].slots, rest.days[0].state), (Some(1_440), DayState::Settled));
    let closing = read(vec![made(1, 1, first_slot(N0 + 1) + 1, 0x61, &[], true)], 1, N0 - 1);
    assert_eq!(network::days(&closing, &info(), None, None, 30).unwrap().days[1].state, DayState::Closing);
    let mut none = info();
    none.start_day = None;
    let empty = network::days(&r, &none, None, None, 30).unwrap();
    assert_eq!((empty.first_day, empty.days.len()), (None, 0));
    assert_eq!(network::account_text(&addr(0xb2)), format!("0x{}", "b2".repeat(20)));
    assert_eq!(network::account_text(&b32(0xb2)), format!("0x{}", "b2".repeat(32)));
}

/// A turn whose roster copy the logs don't hold (written by no run, or
/// lost to damage) can't place its votes: the day reads as part recorded,
/// never as whole with votes missing.
#[test]
fn votes_with_no_roster_copy_leave_the_day_part_recorded() {
    let d1 = first_slot(N0 + 1);
    let mut lost = made(1, 1, d1 + 1, 0x61, &[(d1, 0x62, 0x62)], true);
    lost.turn.as_mut().unwrap().copies.clear();
    let r = read(vec![lost], 1, N0);
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d.blocks, d.recorded.votes), (Some(1), Coverage::Part));
    assert_eq!(d.votes.as_ref().map(|v| v.count), Some(0));
    let b = network::blocks(&r, &info(), N0 + 1, None, 60).unwrap();
    assert_eq!((b.recorded, b.rows.len(), b.rows[0].votes.len()), (Coverage::Part, 1, 0));
}

/// A node whose ledger began mid-walk (its first blocks indexed from their
/// bytes alone) holds only some of the day before's rows: that day's
/// awards read as part recorded, and never as final.
#[test]
fn a_day_paid_before_the_ledger_starts_is_part_recorded_never_final() {
    let d1 = first_slot(N0 + 1);
    let mut bytes_only = made(1, 1, d1 + 1, 0x61, &[], false);
    bytes_only.block.executed = false;
    let mut rest = made(2, 2, d1 + 9, 0x62, &[], true);
    rest.block.settled = vec![row(0xb2, 0x63, Some(N0), N0, 4 * E, 0, 0)];
    let r = read(vec![bytes_only, rest, made(3, 3, first_slot(N0 + 2), 0x61, &[], true)], 3, N0 + 1);
    let d0 = network::day(&r, &info(), N0, 0, 250).unwrap();
    assert_eq!((d0.recorded.awards, d0.final_), (Coverage::Part, false));
    assert_eq!(d0.paid.as_ref().map(|p| p.award.total.0), Some(4 * E), "what the node holds, marked");
    let list = network::days(&r, &info(), Some(N0), Some(N0), 1).unwrap();
    assert_eq!((list.days[0].recorded.awards, list.days[0].final_), (Coverage::Part, false));
}

/// The day's last votes ride in the next day's first blocks: when one of
/// those has no turn, the day's votes read as part recorded and the day
/// isn't final, though each of its own blocks is recorded.
#[test]
fn a_missing_turn_in_the_next_days_first_blocks_leaves_the_votes_part() {
    let d1 = first_slot(N0 + 1);
    let d2 = first_slot(N0 + 2);
    let mut settle = made(4, 4, d2 + 20, 0x64, &[], true);
    settle.block.settled = vec![row(0xa1, 0x61, Some(N0 + 1), N0 + 1, E, E, 0)];
    let blocks = vec![
        made(1, 1, d1 + 1, 0x61, &[], true),
        made(2, 2, d1 + 2, 0x61, &[(d1 + 1, 0x62, 0x62)], true),
        made(3, 3, d2, 0x62, &[(d2 - 1, 0x61, 0x61)], false),
        settle,
    ];
    let r = read(blocks, 4, N0 + 1);
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d.recorded.blocks, d.recorded.votes, d.final_), (Coverage::All, Coverage::Part, false));
    assert_eq!(d.votes.as_ref().map(|v| v.count), Some(1), "the votes recorded, not the day's whole");
    // With the next day's first block recorded, the votes are whole.
    let d1s = first_slot(N0 + 1);
    let mut settle = made(4, 4, d2 + 20, 0x64, &[], true);
    settle.block.settled = vec![row(0xa1, 0x61, Some(N0 + 1), N0 + 1, E, E, 0)];
    let whole = read(
        vec![
            made(1, 1, d1s + 1, 0x61, &[], true),
            made(2, 2, d1s + 2, 0x61, &[(d1s + 1, 0x62, 0x62)], true),
            made(3, 3, d2, 0x62, &[(d2 - 1, 0x61, 0x61)], true),
            settle,
        ],
        4,
        N0 + 1,
    );
    let d = network::day(&whole, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!((d.recorded.votes, d.final_, d.votes.as_ref().map(|v| v.count)), (Coverage::All, true, Some(2)));
}

/// An own bucket's first day is its own last settle's day on, which can be
/// days before the walk's: it never makes the day a lump, nor marks the
/// days before as paid with it.
#[test]
fn an_own_buckets_earlier_first_day_is_no_lump() {
    let mut settle = made(2, 2, first_slot(N0 + 2) + 8, 0x61, &[], true);
    settle.block.settled =
        vec![row(0xa1, 0x61, Some(N0 + 1), N0 + 1, E, 0, 0), row(0xa1, 0, Some(N0 - 1), N0 + 1, 0, 0, 3 * E)];
    let r = read(vec![made(1, 1, first_slot(N0 + 1), 0x61, &[], true), settle], 2, N0 + 1);
    let d = network::day(&r, &info(), N0 + 1, 0, 250).unwrap();
    assert_eq!(d.paid_for.map(|p| p.first_day), Some(Some(N0 + 1)), "the walk's days, from its key rows");
    let own = d.keys.iter().find(|k| k.key_id.is_none()).unwrap();
    assert_eq!(own.paid_for.map(|p| p.first_day), Some(Some(N0 - 1)), "the bucket's own days, on its row");
    assert!(network::day(&r, &info(), N0, 0, 250).unwrap().paid_with.is_empty());
}

/// A node begun at a checkpoint has kept no block yet: the days' blocks
/// read as unknown, never as none.
#[test]
fn an_index_with_no_block_counts_no_day() {
    let mut r = read(vec![made(1, 1, first_slot(N0 + 1), 0x61, &[], true)], 1, N0);
    r.index = Arc::new(RwLock::new(Index::in_memory_with_days()));
    let list = network::days(&r, &info(), None, None, 30).unwrap();
    assert!(list.days.iter().all(|d| d.blocks.is_none()));
    let b = network::blocks(&r, &info(), N0 + 1, None, 60).unwrap();
    assert_eq!((b.blocks, b.not_recorded, b.recorded), (None, None, Coverage::None));
}

/// P61 8.2 (the build judge's defect 1): a backup's block counts for the
/// backup's key and account on every read path, as the chain counts it in
/// KeyDay.blocks: the index's record and the day log's turn the engine
/// keeps it by (`read::ports::rows`), the network day's blocks per key, its
/// blocks with their proposer, and its blocks by account; never for the
/// slot's drawn proposer. The block's row says it is the backup's.
#[test]
fn a_backup_block_counts_for_its_maker_on_every_read_path() {
    use chain_block::testing::{key_day, sched as chain_sched, Body, Chain as TestChain, N0 as C0, T0 as CT0};
    use chain_node::store::BlockRecord;
    struct Listed(Vec<RosterEntry>);
    impl RosterAt for Listed {
        fn at(&self, _: u32) -> Option<(B32, &[RosterEntry])> {
            Some(([0x7e; 32], self.0.as_slice()))
        }
    }
    // The test chain's clock (6-hour slots, two an epoch) with rule
    // version 4 from N0 + 3, slot 12; slot 13 is epoch 6's second slot.
    let e =
        |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| Entry::new(version, params, 4 * day, CT0 + day * DAY_MS);
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    let mut c = TestChain::new(chain_sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)]));
    c.apply(&c.build(1, Body::default()));
    let (p, b) = (c.proposer(13), c.backup(13).expect("slot 13's backup"));
    assert_ne!(p.account, b.account);
    let (parent, day) = (c.root, C0 + 3);
    let blk = c.build_by(13, Body::default(), b);
    let a = c.apply(&blk);
    // The chain: one block for the backup's key, none for the proposer's.
    assert_eq!(key_day(&c.state, day, &b.key_id).map(|k| k.blocks), Some(1));
    assert!(key_day(&c.state, day, &p.key_id).is_none_or(|k| k.blocks == 0));
    // The engine's rows for the kept block.
    let record = BlockRecord { root: blk.root(), parent, slot: 13, height: 2, day, beside: a.beside.clone() };
    let (ib, turn) =
        chain_node::read::ports::rows(&record, &a, &blk.block.body, &c.sched, &Listed(c.list(day).to_vec()));
    assert_eq!((ib.proposer_key, ib.proposer_account), (b.key_id, b.account));
    assert_eq!((turn.turn.proposer, turn.turn.proposer_account, turn.turn.rank), (b.key_id, b.account, 1));
    // A read whose head is that block, above its finalized one.
    let mut ix = Index::in_memory_with_days();
    ix.kept_turn(ib, Some(&turn)).unwrap();
    let time_ms = c.sched.slot_start_ms(13).unwrap();
    let head = Point { root: blk.root(), slot: 13, height: 2, time_ms };
    let sched = Arc::new(c.sched.clone());
    let r = ChainRead {
        head,
        finalized: Point::default(),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: Point::default(),
        safe_epoch: 0,
        above_final: [blk.root()].into_iter().collect(),
        base_fees: Vec::new(),
        schedule: sched.clone(),
        own: Arc::new(Vec::new()),
        accounts: Vec::new(),
        day: Some(DayRead { day, finished_day: day - 1, ..DayRead::default() }),
        state_records: 0,
        index: Arc::new(RwLock::new(ix)),
        at_ms: time_ms,
        days: Default::default(),
    };
    let info = ChainInfo {
        network_id: Some(chain_block::testing::NID),
        start_day: Some(C0),
        start_ms: Some(CT0),
        schedule: Some(sched),
        ..info()
    };
    let key = |k: &B32| node_api::hex::h32(k);
    let d = network::day(&r, &info, day, 0, 250).unwrap();
    let blocks_of =
        |k: &B32| d.keys.iter().find(|x| x.key_id.as_deref() == Some(key(k).as_str())).and_then(|x| x.blocks);
    assert_eq!(blocks_of(&b.key_id), Some(1), "the backup's key: KeyDay.blocks");
    assert!(blocks_of(&p.key_id).is_none_or(|n| n == 0), "the drawn proposer's: none");
    // The day's own count: the index here holds no block below this one,
    // so it counts days only from the next, as a node begun past genesis.
    assert!(d.blocks.is_none_or(|n| n == 1), "{:?}", d.blocks);
    let rows = network::blocks(&r, &info, day, None, 60).unwrap();
    assert_eq!(rows.rows.len(), 1);
    let maker = &rows.rows[0].proposer;
    assert_eq!(
        (maker.key_id.as_str(), maker.account.as_deref(), maker.backup),
        (key(&b.key_id).as_str(), Some(network::account_text(&b.account).as_str()), true)
    );
    let by = |acct: &B32| network::blocks_by(&r, &info, day, None, 60, Some(acct)).unwrap().rows.len();
    assert_eq!((by(&b.account), by(&p.account)), (1, 0));
}
