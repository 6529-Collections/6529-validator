//! The node's awards archive (`chain_exec::archive`): the records a kept
//! block gives (`of_block`), the anchor's roster (`of_fix`) and a
//! finalization's roots (`of_final`); version 1's bytes and the logs'
//! frame; and the golden vectors the node's tests read,
//! `vectors/archive/v1.json`.
//!
//! The schedule here is rule version 1 with 16 slots a day and 4 to an
//! epoch, from day N0's start: day N0 + i is slots 16i to 16i + 15 and
//! epochs 4i to 4i + 3.

use chain_econ::daily::{AwardSplit, DayStart, Splits};
use chain_exec::archive::{
    self, kind, ArchiveError, Bad, BlockFacts, DayRecord, Decoded, Draw, FinalRoots, Group, GroupVote, Head, KeyRow,
    Proposer, Record, RosterCopy, RosterRow, Slots, Verdict, Votes, Walk, Wide,
};
use chain_exec::awards::Earned;
use chain_exec::consensus::committees::EpochDraw;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::slot::SlotRan;
use chain_exec::consensus::votes::First;
use chain_exec::consensus::RosterEntry;
use chain_exec::settle::{AwardParts, DayParts, DayRead, KeyRead, Ran, Started, Unit};
use chain_exec::switch::Switched;
use chain_exec::typed::Roster;
use chain_tx::hash::{hex, unhex, B32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::{json, Value as Json};

const DAY_MS: u64 = 86_400_000;
const N0: u32 = 20_000;
const ROOT: B32 = [0xC1; 32];
const HEIGHT: u64 = 4_321;
const E18: u128 = 1_000_000_000_000_000_000;

fn k(b: u8) -> B32 {
    [b; 32]
}

fn sched() -> Schedule {
    let mut r = Rules::v1([0; 32]);
    (r.slot_ms, r.slots_per_epoch) = ((DAY_MS / 16) as u32, 4);
    Schedule::new(vec![Entry::new(1, r.params(), 0, u64::from(N0) * DAY_MS)], [0; 32])
}

fn head(day: u32) -> Head {
    Head { day, root: ROOT, height: HEIGHT }
}

/// Epoch e's draw, as slot processing makes it here.
fn drawn(e: u64) -> EpochDraw {
    EpochDraw {
        epoch: e,
        first_slot: 4 * e,
        day: N0 + (e / 4) as u32,
        slots_per_epoch: 4,
        n: 20,
        k: 1,
        seed: k(e as u8),
    }
}

fn kept_draw(e: u64) -> Draw {
    Draw { epoch: e, first_slot: 4 * e, slots_per_epoch: 4, n: 20, k: 1, seed: k(e as u8) }
}

fn entry(key: u8, weight: u64) -> RosterEntry {
    let mut pubkey = [0u8; 48];
    for (i, b) in pubkey.iter_mut().enumerate() {
        *b = key ^ i as u8;
    }
    RosterEntry { key_id: k(key), pubkey, account: k(0xA0 | key & 0x0F), weight, first: false, active: true }
}

/// A kept block's facts, owned.
#[derive(Clone)]
struct Kept {
    parent_slot: u64,
    slot: u64,
    proposer: RosterEntry,
    slots: SlotRan,
    fixes: Vec<Fixed>,
    first: Vec<First>,
    earned: Earned,
    start: Option<Started>,
    done: Option<u32>,
    units: Vec<Ran>,
}

impl Kept {
    /// A block at `slot` after one at `parent_slot` that ran `slots`.
    fn new(parent_slot: u64, slot: u64, slots: SlotRan) -> Kept {
        Kept {
            parent_slot,
            slot,
            proposer: entry(0x11, 30),
            slots,
            fixes: Vec::new(),
            first: Vec::new(),
            earned: Earned { proposer: Some(k(0xA1)), votes: Vec::new() },
            start: None,
            done: None,
            units: Vec::new(),
        }
    }

    fn records(&self) -> Result<Vec<Record>, ArchiveError> {
        let f = BlockFacts {
            root: ROOT,
            height: HEIGHT,
            slot: self.slot,
            parent_slot: self.parent_slot,
            proposer: &self.proposer,
            slots: &self.slots,
            fixes: &self.fixes,
            first: &self.first,
            earned: &self.earned,
            start: self.start.as_ref(),
            done: self.done,
            units: &self.units,
        };
        archive::of_block(&f, &sched())
    }
}

fn ran(weights: &[(u64, u64)], whole: &[(u64, u64)], draws: &[u64]) -> SlotRan {
    SlotRan {
        weights: weights.to_vec(),
        whole: whole.to_vec(),
        draws: draws.iter().map(|&e| drawn(e)).collect(),
        ..SlotRan::default()
    }
}

fn slots_of(rs: &[Record], day: u32) -> &Slots {
    rs.iter()
        .find_map(|r| match r {
            Record::Slots(h, s) if h.day == day => Some(s),
            _ => None,
        })
        .unwrap()
}

// ------------------------------------------------------------ of_block

/// A block at slot 37 (day N0 + 2, epoch 9) after one at slot 6 (day N0,
/// epoch 1), its slot processing run to slot 37 at once: slot 7 of the
/// parent's epoch slot by slot, epochs 2 to 8 whole, its own epoch 9's
/// slots 36 and 37 slot by slot. Day N0's W is 100, N0 + 1's 120 and
/// N0 + 2's 140.
fn gap_one_shot() -> SlotRan {
    ran(
        &[(7, 30), (36, 35), (37, 35)],
        &[(2, 100), (3, 100), (4, 120), (5, 120), (6, 120), (7, 120), (8, 140)],
        &[1, 9],
    )
}

/// The same run a day at a time, to slots 15, 31 and 37: each day's last
/// epoch, whose next starts after that day's run, slot by slot with its
/// draw, its W_s adding up to the day's W.
fn gap_by_day() -> SlotRan {
    let mut weights = vec![(7, 30)];
    weights.extend((12..16).map(|s| (s, 25)));
    weights.extend((28..32).map(|s| (s, 30)));
    weights.extend([(36, 35), (37, 35)]);
    ran(&weights, &[(2, 100), (4, 120), (5, 120), (6, 120), (8, 140)], &[1, 3, 7, 9])
}

#[test]
fn a_gap_run_a_day_at_a_time_gives_the_one_shot_records() {
    let one = Kept::new(6, 37, gap_one_shot()).records().unwrap();
    let by_day = Kept::new(6, 37, gap_by_day()).records().unwrap();
    assert_eq!(one, by_day);
    assert_eq!(archive::encode(&one[0]), archive::encode(&by_day[0]));
    // Day N0: the parent's epoch's last slot, then whole epochs 2 and 3.
    let d0 = slots_of(&one, N0);
    assert_eq!((&d0.weights, &d0.whole, &d0.draws), (&vec![(7, 30)], &vec![(2, 100), (3, 100)], &vec![kept_draw(1)]));
    assert_eq!((d0.proposer, d0.slot), (None, 37));
    let d1 = slots_of(&one, N0 + 1);
    assert_eq!((d1.weights.len(), &d1.whole, d1.draws.len()), (0, &vec![(4, 120), (5, 120), (6, 120), (7, 120)], 0));
    let own = slots_of(&one, N0 + 2);
    assert_eq!(
        (&own.weights, &own.whole, &own.draws),
        (&vec![(36, 35), (37, 35)], &vec![(8, 140)], &vec![kept_draw(9)])
    );
}

#[test]
fn an_epoch_whose_next_starts_at_the_blocks_slot_is_whole() {
    // A block at slot 32, the first of day N0 + 2: epoch 7 (slots 28 to
    // 31) ends where the block's own epoch starts, so a run to slot 32 at
    // once adds it whole, and a run to 31 first weighs it slot by slot.
    let one = ran(&[(7, 30), (32, 35)], &[(2, 100), (3, 100), (4, 120), (5, 120), (6, 120), (7, 120)], &[1, 8]);
    let mut weights = vec![(7, 30)];
    weights.extend((12..16).map(|s| (s, 25)));
    weights.extend((28..32).map(|s| (s, 30)));
    weights.push((32, 35));
    let by_day = ran(&weights, &[(2, 100), (4, 120), (5, 120), (6, 120)], &[1, 3, 7, 8]);
    let one = Kept::new(6, 32, one).records().unwrap();
    assert_eq!(one, Kept::new(6, 32, by_day).records().unwrap());
    assert_eq!(slots_of(&one, N0 + 1).whole, [(4, 120), (5, 120), (6, 120), (7, 120)]);
}

#[test]
fn epoch_0_and_the_parents_epoch_stay_slot_by_slot() {
    // The chain's first block at slot 9: epoch 0's slots 1 to 3 (its slot
    // 0 is the anchor's and counts 0) and epoch 2's 8 and 9 slot by slot,
    // epoch 1 whole. Epoch 0 is never whole, though its next starts by 9.
    let r = Kept::new(0, 9, ran(&[(1, 5), (2, 5), (3, 5), (8, 25), (9, 25)], &[(1, 100)], &[0, 2])).records().unwrap();
    let own = slots_of(&r, N0);
    assert_eq!(own.weights, [(1, 5), (2, 5), (3, 5), (8, 25), (9, 25)]);
    assert_eq!((&own.whole, &own.draws), (&vec![(1, 100)], &vec![kept_draw(0), kept_draw(2)]));
    // The parent's epoch: slot 6's epoch 1 starts at 4, before the
    // parent's slot, so its slot 7 stays slot by slot, though its next
    // epoch starts at the block's slot 8.
    let r = Kept::new(6, 8, ran(&[(7, 30), (8, 25)], &[], &[1, 2])).records().unwrap();
    assert_eq!((slots_of(&r, N0).weights.clone(), slots_of(&r, N0).whole.len()), (vec![(7, 30), (8, 25)], 0));
    // A parent at its epoch's first slot: the epoch's later slots stay
    // slot by slot, though its next epoch starts by the block's slot.
    let r = Kept::new(8, 12, ran(&[(9, 25), (10, 25), (11, 25), (12, 25)], &[], &[2, 3])).records().unwrap();
    assert_eq!(slots_of(&r, N0).weights, [(9, 25), (10, 25), (11, 25), (12, 25)]);
    assert_eq!(slots_of(&r, N0).draws, [kept_draw(2), kept_draw(3)]);
}

#[test]
fn one_draw_per_epoch_and_none_for_a_whole_one() {
    // A run split inside an epoch draws it twice, the same draw: kept once.
    let mut twice = gap_by_day();
    twice.draws.push(drawn(9));
    assert_eq!(Kept::new(6, 37, twice).records(), Kept::new(6, 37, gap_one_shot()).records());
    let mut other = gap_by_day();
    other.draws.push(EpochDraw { seed: k(0xEE), ..drawn(9) });
    assert_eq!(Kept::new(6, 37, other).records(), Err(ArchiveError::Facts("two different draws of one epoch")));
    let no_draw = "a weighed epoch with no draw, or a draw with no weights";
    let mut missing = gap_by_day();
    missing.draws.retain(|d| d.epoch != 9);
    assert_eq!(Kept::new(6, 37, missing).records(), Err(ArchiveError::Facts(no_draw)));
    // A draw of an epoch not weighed, whole in the run or not run at all.
    for e in [5, 8] {
        let mut stray = gap_one_shot();
        stray.draws.push(drawn(e));
        assert_eq!(Kept::new(6, 37, stray).records(), Err(ArchiveError::Facts(no_draw)), "epoch {e}");
    }
    let stray = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9, 10])).records();
    assert_eq!(stray, Err(ArchiveError::Facts(no_draw)));
}

#[test]
fn slot_processing_execution_never_makes_is_refused() {
    let refused = |slots: SlotRan, why: &'static str| {
        assert_eq!(Kept::new(6, 37, slots).records(), Err(ArchiveError::Facts(why)), "{why}");
    };
    let mut part = gap_by_day();
    part.weights.retain(|w| w.0 != 13);
    refused(part, "an epoch weighed in part");
    let mut both = gap_by_day();
    both.whole.push((3, 100));
    both.whole.sort();
    refused(both, "an epoch both weighed and whole");
    let mut twice = gap_one_shot();
    twice.whole.push((8, 140));
    refused(twice, "an epoch whole twice");
    let mut back = gap_one_shot();
    back.weights.swap(1, 2);
    refused(back, "slot processing's weights out of order or outside the block's slots");
    let mut again = gap_one_shot();
    again.weights.insert(1, (7, 30));
    refused(again, "slot processing's weights out of order or outside the block's slots");
    for outside in [6, 38] {
        let mut s = gap_one_shot();
        s.weights.push((outside, 1));
        s.weights.sort();
        refused(s, "slot processing's weights out of order or outside the block's slots");
    }
    let mut big = gap_one_shot();
    big.draws[1].n = 70_000;
    refused(big, "a draw's roster past 16 bits");
    let mut big = gap_one_shot();
    big.draws[1].k = 70_000;
    refused(big, "a draw's committees past 16 bits");
    assert_eq!(
        Kept::new(37, 37, ran(&[], &[], &[])).records(),
        Err(ArchiveError::Facts("a block whose slot is not after its parent's"))
    );
}

fn vote(slot: u64, key: u8, index: u32, w: u64, weight: u64) -> First {
    First { slot, key_id: k(key), account: k(0xA0 | key & 0x0F), w, index, weight }
}

/// A block at slot 37 after slot 36, with six first-included votes.
fn voting() -> Kept {
    let mut b = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9]));
    b.first = vec![
        vote(36, 0x11, 0, 10, 10),
        vote(31, 0x13, 3, 12, 12),
        vote(36, 0x12, 2, 0, 9),
        vote(35, 0x14, 1, 7, 9),
        vote(35, 0x15, 4, 5, 5),
        vote(36, 0x16, 5, 11, 10),
    ];
    b.earned.votes = vec![Some(k(0xA1)), None, None, Some(k(0xA4)), Some(k(0xA5)), None];
    b
}

#[test]
fn votes_go_by_day_and_slot_with_their_flags() {
    let r = voting().records().unwrap();
    let votes: Vec<(u32, &Votes)> = r
        .iter()
        .filter_map(|r| match r {
            Record::Votes(h, v) => Some((h.day, v)),
            _ => None,
        })
        .collect();
    let gv = |index, flags| GroupVote { index, flags };
    let (c, e) = (GroupVote::COUNTED, GroupVote::EARNED);
    assert_eq!(
        votes,
        [
            (N0 + 1, &Votes { groups: vec![Group { slot: 31, votes: vec![gv(3, c)] }], wide: vec![] }),
            (
                N0 + 2,
                &Votes {
                    groups: vec![
                        Group { slot: 35, votes: vec![gv(4, c | e)] },
                        Group { slot: 36, votes: vec![gv(0, c | e), gv(2, 0)] },
                    ],
                    wide: vec![
                        Wide { slot: 35, index: 1, w: 7, earned: true },
                        Wide { slot: 36, index: 5, w: 11, earned: false },
                    ],
                }
            ),
        ]
    );
    let mut b = voting();
    b.earned.votes[2] = Some(k(0xA2));
    assert_eq!(b.records(), Err(ArchiveError::Facts("a vote earned with a w of 0")));
    let mut b = voting();
    b.earned.votes.pop();
    assert_eq!(b.records(), Err(ArchiveError::Facts("an Earned whose votes are not the block's first-included votes")));
    let mut b = voting();
    b.first[0].index = 65_536;
    assert_eq!(b.records(), Err(ArchiveError::Facts("a roster index past 16 bits")));
}

#[test]
fn a_record_past_the_formats_limits_is_refused() {
    // 2^20 + 1 votes for one slot: one group past the list limit.
    let mut b = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9]));
    b.first = vec![vote(36, 0x11, 0, 10, 10); (1 << 20) + 1];
    b.earned.votes = vec![None; b.first.len()];
    assert_eq!(b.records(), Err(ArchiveError::Facts("a record past the format's limits")));
    b.first.pop();
    b.earned.votes.pop();
    assert_eq!(b.records().map(|r| r.len()), Ok(2));
}

fn fix(day: u32, w: u64, entries: Vec<RosterEntry>) -> Fixed {
    let record = Roster { roster_root: k(day as u8), w, accounts: 2, keys: entries.len() as u32, ..Roster::default() };
    Fixed { day, record, entries, dropped: Vec::new(), work: 0, seat_reads: 0, identity_reads: 0, settled: false }
}

#[test]
fn of_fix_keeps_the_record_and_each_entrys_code_and_flags() {
    let mut es = vec![entry(0x11, 30), entry(0x12, 0), entry(0x13, 30), entry(0x14, 5)];
    (es[0].first, es[0].active) = (true, true);
    (es[1].first, es[1].active) = (true, false);
    (es[2].first, es[2].active) = (false, true);
    (es[3].first, es[3].active) = (false, false);
    let r = archive::of_fix(k(0xAA), 0, &fix(N0, 65, es.clone()));
    let Record::Roster(h, copy) = r else { panic!("not a ROSTER") };
    assert_eq!(h, Head { day: N0, root: k(0xAA), height: 0 });
    assert_eq!((copy.roster_root, copy.w, copy.accounts), (k(N0 as u8), 65, 2));
    let row = |e: &RosterEntry, flags| RosterRow {
        key_id: e.key_id,
        account: e.account,
        weight: e.weight,
        code: e.pubkey[44..].try_into().unwrap(),
        flags,
    };
    assert_eq!(copy.entries, [row(&es[0], 3), row(&es[1], 1), row(&es[2], 2), row(&es[3], 0)]);
    // The code is the public key's last 4 bytes.
    assert_eq!(copy.entries[0].code, [0x11 ^ 44, 0x11 ^ 45, 0x11 ^ 46, 0x11 ^ 47]);
}

#[test]
fn the_last_fix_of_a_day_wins() {
    let rosters = |b: &Kept| -> Vec<(u32, u64)> {
        b.records()
            .unwrap()
            .into_iter()
            .filter_map(|r| match r {
                Record::Roster(h, c) => Some((h.day, c.w)),
                _ => None,
            })
            .collect()
    };
    let mut b = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9]));
    b.fixes = vec![fix(N0 + 3, 60, vec![entry(0x11, 60)]), fix(N0 + 4, 70, vec![]), fix(N0 + 3, 80, vec![])];
    assert_eq!(rosters(&b), [(N0 + 3, 80), (N0 + 4, 70)]);
    // A SlotRan whose fixes the frame left in: read first, so `fixes`,
    // the block's later, still wins.
    b.slots.fixes = vec![fix(N0 + 3, 50, vec![])];
    b.fixes = vec![fix(N0 + 3, 90, vec![])];
    assert_eq!(rosters(&b), [(N0 + 3, 90)]);
    b.fixes.clear();
    assert_eq!(rosters(&b), [(N0 + 3, 50)]);
}

fn split(seed: u128) -> AwardSplit {
    AwardSplit { amount: seed * 7, total: seed * 11, cut_remainder: seed * 13, cut_key: k(seed as u8) }
}

fn splits(seed: u128) -> Splits {
    Splits {
        proposer_issue: split(seed),
        voter_issue: split(seed + 1),
        proposer_return: split(seed + 2),
        voter_return: split(seed + 3),
    }
}

/// A walk of N0 and N0 + 1, every field its own value.
fn started() -> Started {
    let day_start = |day: u32, x: u128| DayStart {
        day,
        issuance: x + 1,
        returned: x + 2,
        splits: splits(x),
        keys: 2,
        work: 9,
        issued_before: x + 3,
        pool_before: x + 4,
        paid_issue: x + 5,
        paid_return: x + 6,
    };
    let key = |key: u8, index: u32, incident: u8| KeyRead {
        key_id: k(key),
        account: k(0xA0 | key & 0x0F),
        index,
        blocks: 10 + index,
        votes: 100 + u128::from(index),
        incident,
    };
    Started {
        day: N0,
        last_day: N0 + 1,
        currency: k(0xCC),
        days: vec![day_start(N0, 100), day_start(N0 + 1, 200)],
        read: vec![
            DayRead { day: N0, slots: 16, vote_total: 1_000, keys: vec![key(0x11, 0, 0), key(0x12, 1, 2)] },
            DayRead { day: N0 + 1, slots: 15, vote_total: 900, keys: vec![key(0x13, 0, 0)] },
        ],
        ..Started::default()
    }
}

#[test]
fn a_start_gives_a_start_record_for_each_day() {
    let mut b = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9]));
    b.start = Some(started());
    let days: Vec<(Head, DayRecord)> = b
        .records()
        .unwrap()
        .into_iter()
        .filter_map(|r| match r {
            Record::Start(h, d) => Some((h, d)),
            _ => None,
        })
        .collect();
    let st = started();
    let row = |r: &KeyRead| KeyRow {
        key_id: r.key_id,
        account: r.account,
        index: r.index,
        blocks: r.blocks,
        votes: r.votes,
        incident: r.incident,
    };
    let want = |i: usize| {
        let (ds, rd) = (&st.days[i], &st.read[i]);
        (
            head(ds.day),
            DayRecord {
                walk_first: N0,
                walk_last: N0 + 1,
                currency: k(0xCC),
                issuance: ds.issuance,
                returned: ds.returned,
                slots: rd.slots,
                vote_total: rd.vote_total,
                issued_before: ds.issued_before,
                pool_before: ds.pool_before,
                paid_issue: ds.paid_issue,
                paid_return: ds.paid_return,
                splits: ds.splits,
                keys: rd.keys.iter().map(row).collect(),
            },
        )
    };
    assert_eq!(days, [want(0), want(1)]);
    assert_eq!(days[0].1.issuance, 101);
    let mut b2 = b.clone();
    b2.start.as_mut().unwrap().read.pop();
    assert_eq!(b2.records(), Err(ArchiveError::Facts("a start whose days and reads differ")));
    b.start.as_mut().unwrap().read[1].day = N0 + 2;
    assert_eq!(b.records(), Err(ArchiveError::Facts("a start whose days and reads differ")));
}

fn settled(key: u8, days: &[(u32, u8)]) -> Unit {
    Unit::Settled {
        account: k(0xA0 | key & 0x0F),
        key_id: k(key),
        first: days[0].0,
        cycle: days[days.len() - 1].0,
        award: 0,
        parts: AwardParts::default(),
        released: 0,
        fees: 0,
        forfeited: 0,
        charged: 0,
        unvested: 0,
        removed: false,
        claimable_paid: 0,
        credits: Vec::new(),
        days: days.iter().map(|&(day, step)| DayParts { day, parts: AwardParts::default(), step }).collect(),
    }
}

fn unit_ran(units: Vec<Unit>) -> Ran {
    Ran {
        account: k(0xA1),
        key_id: k(0x11),
        index: 1,
        work: 0,
        account_done: false,
        account_removed: false,
        off_roster: false,
        units,
    }
}

#[test]
fn unpaid_lists_each_day_a_unit_read_at_a_step_above_0() {
    let mut b = Kept::new(36, 37, ran(&[(37, 35)], &[], &[9]));
    let folded = Unit::Folded {
        account: k(0xA2),
        key_id: k(0x12),
        to: k(0xA2),
        to_key: [0; 32],
        forfeited: 0,
        unvested: 0,
        fees: 0,
    };
    b.units = vec![
        unit_ran(vec![settled(0x13, &[(N0, 0), (N0 + 1, 2)]), settled(0x11, &[(N0, 1), (N0 + 1, 0)])]),
        // An exact own fold whose receiving bucket's days read a step: the
        // index's settled rows flatten its `dest`, and so does `unpaid`.
        unit_ran(vec![Unit::Exact {
            dest: Some(Box::new(settled(0x12, &[(N0, 3)]))),
            fold: Box::new(folded),
            passed: None,
        }]),
        // The same pair again, from a later unit: listed once.
        unit_ran(vec![settled(0x13, &[(N0 + 1, 1)]), Unit::LeftUnsettled { account: k(0xA3) }]),
    ];
    let r = b.records().unwrap();
    let own = slots_of(&r, N0 + 2);
    assert_eq!(own.unpaid, [(N0, k(0x11)), (N0, k(0x12)), (N0 + 1, k(0x13))]);
    let mut dest_only = b.clone();
    dest_only.units.drain(..1);
    dest_only.units.pop();
    assert_eq!(slots_of(&dest_only.records().unwrap(), N0 + 2).unpaid, [(N0, k(0x12))]);
    // It encodes and decodes: sorted, no repeat.
    let bytes = archive::encode(r.last().unwrap());
    assert_eq!(archive::decode(&bytes), Ok(Decoded::Record(r.last().unwrap().clone())));
}

#[test]
fn the_records_come_in_order_and_the_own_days_slots_lists_the_others() {
    let mut b = voting();
    (b.parent_slot, b.slots) = (6, gap_one_shot());
    b.slots.switch = Some((16, switched()));
    b.fixes = vec![fix(N0 + 3, 60, vec![])];
    b.start = Some(started());
    (b.done, b.earned.proposer) = (Some(N0), None);
    b.units = vec![unit_ran(vec![settled(0x13, &[(N0 + 1, 2)])])];
    let r = b.records().unwrap();
    let order: Vec<(u8, u32)> = r.iter().map(|r| (r.kind(), r.head().day)).collect();
    use kind::*;
    let others = [
        (SLOTS, N0),
        (SLOTS, N0 + 1),
        (VOTES, N0 + 1),
        (VOTES, N0 + 2),
        (ROSTER, N0 + 3),
        (START, N0),
        (START, N0 + 1),
    ];
    assert_eq!(order[..7], others);
    assert_eq!(order[7], (SLOTS, N0 + 2));
    assert!(r.iter().all(|r| *r.head() == head(r.head().day)));
    let own = slots_of(&r, N0 + 2);
    assert_eq!(own.others, others);
    assert_eq!(
        (own.proposer, own.done, own.switch),
        (Some(Proposer { key_id: k(0x11), credited: false }), Some(N0), None)
    );
    assert_eq!(own.unpaid, [(N0 + 1, k(0x13))]);
    // The switch sits in its slot's day; an earlier day's SLOTS lists
    // nothing and names no proposer.
    let d1 = slots_of(&r, N0 + 1);
    assert_eq!((d1.switch, d1.proposer, d1.done), (Some(16), None, None));
    assert!(d1.unpaid.is_empty() && d1.others.is_empty());
    // A credited proposer.
    b.earned.proposer = Some(k(0xA1));
    let r = b.records().unwrap();
    assert_eq!(slots_of(&r, N0 + 2).proposer, Some(Proposer { key_id: k(0x11), credited: true }));
    // Every record round-trips.
    for x in &r {
        assert_eq!(archive::decode(&archive::encode(x)), Ok(Decoded::Record(x.clone())));
    }
}

fn switched() -> Switched {
    Switched { work: 0, shares_deleted: Vec::new(), burned: 0, from_day: N0, cursor: Default::default() }
}

#[test]
fn of_final_gives_a_record_a_day_and_runs_contiguous_to_on() {
    let (fr, fh) = (k(0xF1), 120);
    let roots = [(k(0x17), 17, N0 + 1), (k(0x15), 15, N0), (k(0x16), 16, N0), (k(0x19), 19, N0 + 1), (k(0x15), 15, N0)];
    let r = archive::of_final(fr, fh, &roots, 14);
    let fin = |day, roots: Vec<(u64, B32)>, contiguous_to| {
        Record::Final(Head { day, root: fr, height: fh }, FinalRoots { roots, contiguous_to })
    };
    assert_eq!(
        r,
        [fin(N0, vec![(15, k(0x15)), (16, k(0x16))], 16), fin(N0 + 1, vec![(17, k(0x17)), (19, k(0x19))], 17)]
    );
    // Behind a gap the value stays where it was.
    let r = archive::of_final(fr, fh, &roots, 10);
    assert!(r.iter().all(|x| matches!(x, Record::Final(_, f) if f.contiguous_to == 10)));
    // The anchor's root, at height 0.
    let a = archive::of_final(k(0xA0), 0, &[(k(0xA0), 0, N0)], 0);
    assert_eq!(
        a,
        [Record::Final(
            Head { day: N0, root: k(0xA0), height: 0 },
            FinalRoots { roots: vec![(0, k(0xA0))], contiguous_to: 0 }
        )]
    );
    assert!(archive::of_final(fr, fh, &[], 7).is_empty());
}

// ------------------------------------------------------- bytes, frames

/// The golden records, each kind with its options set and unset.
fn samples() -> Vec<(&'static str, Record)> {
    let gv = |index, flags| GroupVote { index, flags };
    let row = |key: u8, account: u8, weight, code: [u8; 4], flags| RosterRow {
        key_id: k(key),
        account: k(account),
        weight,
        code,
        flags,
    };
    let key = |key: u8, account: u8, index, blocks, votes, incident| KeyRow {
        key_id: k(key),
        account: k(account),
        index,
        blocks,
        votes,
        incident,
    };
    let fin = Head { day: N0 + 1, root: k(0xF1), height: 120 };
    vec![
        (
            "slots_own_day",
            Record::Slots(
                head(N0 + 2),
                Slots {
                    slot: 37,
                    proposer: Some(Proposer { key_id: k(0x11), credited: true }),
                    weights: vec![(36, 35), (37, 35)],
                    whole: vec![(8, 140)],
                    draws: vec![kept_draw(9)],
                    done: Some(N0),
                    switch: None,
                    unpaid: vec![(N0, k(0x12)), (N0, k(0x13)), (N0 + 1, k(0x12))],
                    others: vec![
                        (kind::SLOTS, N0 + 1),
                        (kind::VOTES, N0 + 2),
                        (kind::ROSTER, N0 + 3),
                        (kind::START, N0),
                        (kind::START, N0 + 1),
                    ],
                },
            ),
        ),
        (
            "slots_gap_day",
            Record::Slots(
                head(N0 + 1),
                Slots {
                    slot: 37,
                    whole: vec![(4, 120), (5, 120), (6, 120), (7, 120)],
                    switch: Some(16),
                    ..Slots::default()
                },
            ),
        ),
        (
            "slots_not_credited",
            Record::Slots(
                head(N0 + 2),
                Slots {
                    slot: 38,
                    proposer: Some(Proposer { key_id: k(0x13), credited: false }),
                    weights: vec![(38, 40)],
                    draws: vec![kept_draw(9)],
                    others: vec![(kind::VOTES, N0 + 2)],
                    ..Slots::default()
                },
            ),
        ),
        (
            "votes",
            Record::Votes(
                head(N0 + 2),
                Votes {
                    groups: vec![
                        Group { slot: 35, votes: vec![gv(4, 0x03)] },
                        Group { slot: 36, votes: vec![gv(0, 0x03), gv(2, 0x00), gv(1, 0x01)] },
                    ],
                    wide: vec![Wide { slot: 35, index: 1, w: 7, earned: true }],
                },
            ),
        ),
        (
            "roster",
            Record::Roster(
                head(N0 + 3),
                RosterCopy {
                    roster_root: k(0x5A),
                    w: 60,
                    accounts: 2,
                    entries: vec![
                        row(0x11, 0xA1, 30, [0x1a, 0x2b, 0x3c, 0x4d], 0x03),
                        row(0x12, 0xA1, 0, [0x00, 0x00, 0x00, 0x01], 0x00),
                        row(0x13, 0xA2, 30, [0xff, 0xee, 0xdd, 0xcc], 0x02),
                        row(0x14, 0xA3, 0, [0x0f, 0x1e, 0x2d, 0x3c], 0x01),
                    ],
                },
            ),
        ),
        (
            "start",
            Record::Start(
                head(N0),
                DayRecord {
                    walk_first: N0,
                    walk_last: N0 + 1,
                    currency: k(0xCC),
                    issuance: 3_365_773_500 * E18 / 1_000,
                    returned: 1_000 * E18,
                    slots: 2_880,
                    vote_total: 9_000,
                    issued_before: 400_000_000 * E18,
                    pool_before: 1_000 * E18,
                    paid_issue: 3_000_000 * E18,
                    paid_return: 900 * E18,
                    splits: splits(5 * E18),
                    keys: vec![key(0x11, 0xA1, 0, 12, 300, 0), key(0x12, 0xA2, 1, 3, 70, 2)],
                },
            ),
        ),
        (
            "final",
            Record::Final(
                fin,
                FinalRoots { roots: vec![(17, k(0xE1)), (18, k(0xE2)), (19, k(0xE3))], contiguous_to: 19 },
            ),
        ),
        ("checked_passed", Record::Checked(fin, Verdict { seq: 2, passed: 0x0F, na: 0, walk: 0, by: 1 })),
        (
            "checked_stopped_by_the_switch",
            Record::Checked(Head { day: N0, ..fin }, Verdict { seq: 1, passed: 0x03, na: 0x0C, walk: 2, by: 2 }),
        ),
    ]
}

fn sample(name: &str) -> Record {
    samples().into_iter().find(|s| s.0 == name).unwrap().1
}

fn bytes_of(name: &str) -> Vec<u8> {
    archive::encode(&sample(name))
}

/// Records of a kind or version this build doesn't know.
fn unknown() -> Vec<(&'static str, Vec<u8>)> {
    let mut v2 = bytes_of("slots_gap_day");
    v2[1] = 2;
    v2.extend_from_slice(&[0xAB; 5]);
    let mut k47 = bytes_of("checked_passed");
    k47[0] = 0x47;
    vec![("slots_version_2", v2), ("kind_0x47", k47), ("short_version_2", vec![0x41, 0x02])]
}

/// Bytes decode refuses, each with its reason.
fn refused() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let patch = |name: &str, at: usize, b: u8| {
        let mut x = bytes_of(name);
        x[at] = b;
        x
    };
    let enc = |r: Record| archive::encode(&r);
    let mut slots = match sample("slots_own_day") {
        Record::Slots(_, s) => s,
        _ => unreachable!(),
    };
    let mut other = slots.clone();
    other.others[0].0 = kind::FINAL;
    let other_kind = enc(Record::Slots(head(N0 + 2), other));
    slots.unpaid.swap(0, 1);
    let unsorted = enc(Record::Slots(head(N0 + 2), slots.clone()));
    slots.unpaid[0] = slots.unpaid[1];
    let repeat = enc(Record::Slots(head(N0 + 2), slots));
    let mut votes = match sample("votes") {
        Record::Votes(_, v) => v,
        _ => unreachable!(),
    };
    votes.groups[0].votes[0].flags = 0x02;
    let earned_alone = enc(Record::Votes(head(N0 + 2), votes.clone()));
    votes.groups[0].votes[0].flags = 0x05;
    let flag_4 = enc(Record::Votes(head(N0 + 2), votes));
    let votes_len = bytes_of("votes").len();
    let mut roster = match sample("roster") {
        Record::Roster(_, r) => r,
        _ => unreachable!(),
    };
    roster.entries[1].flags = 0x04;
    let roster_flags = enc(Record::Roster(head(N0 + 3), roster));
    let mut start = match sample("start") {
        Record::Start(_, d) => d,
        _ => unreachable!(),
    };
    start.keys[1].incident = 4;
    let step_4 = enc(Record::Start(head(N0), start));
    let verdict = |v: Verdict| enc(Record::Checked(head(N0), v));
    let ok = Verdict { seq: 1, passed: 0x0F, na: 0, walk: 0, by: 1 };
    let mut past_limit = bytes_of("final")[..46].to_vec();
    past_limit.extend_from_slice(&((1u32 << 20) + 1).to_be_bytes());
    let mut past_bytes = bytes_of("final");
    past_bytes.truncate(46 + 4 + 2 * 40);
    past_bytes.extend_from_slice(&19u64.to_be_bytes());
    let mut after = bytes_of("checked_passed");
    after.push(0);
    vec![
        ("one_byte", vec![0x41], "a record shorter than its kind and version"),
        ("short_header", bytes_of("slots_own_day")[..45].to_vec(), "a record shorter than its header"),
        ("cut_short", bytes_of("roster")[..82].to_vec(), "a record cut short"),
        ("proposer_tag_2", patch("slots_own_day", 54, 2), "an option's tag out of range"),
        ("credited_2", patch("slots_own_day", 87, 2), "a bool out of range"),
        // slots_gap_day: slot, no proposer, no weights, four whole epochs,
        // no draws, then `done`'s tag and `switch`'s.
        ("done_tag_2", patch("slots_gap_day", 54 + 1 + 4 + 4 + 4 * 16 + 4, 2), "an option's tag out of range"),
        ("switch_tag_2", patch("slots_gap_day", 54 + 1 + 4 + 4 + 4 * 16 + 4 + 1, 2), "an option's tag out of range"),
        ("unpaid_out_of_order", unsorted, "an unpaid list out of order or with a repeat"),
        ("unpaid_repeat", repeat, "an unpaid list out of order or with a repeat"),
        ("vote_earned_not_counted", earned_alone, "a vote's flags out of range"),
        ("vote_flags_5", flag_4, "a vote's flags out of range"),
        ("wide_earned_2", patch("votes", votes_len - 1, 2), "a bool out of range"),
        ("roster_flags_4", roster_flags, "a roster entry's flags out of range"),
        ("verdict_passed_0x10", verdict(Verdict { passed: 0x1F, ..ok }), "a verdict's checks out of range"),
        ("verdict_na_0x10", verdict(Verdict { na: 0x10, ..ok }), "a verdict's checks out of range"),
        ("verdict_walk_3", verdict(Verdict { walk: 3, ..ok }), "a verdict's walk out of range"),
        ("verdict_by_0", verdict(Verdict { by: 0, ..ok }), "a verdict's checker out of range"),
        ("verdict_by_3", verdict(Verdict { by: 3, ..ok }), "a verdict's checker out of range"),
        ("list_past_2_20", past_limit, "a list past 2^20 items"),
        ("list_past_its_bytes", past_bytes, "a list longer than its record"),
        ("bytes_after_the_body", after, "bytes after the record's body"),
        // Values no writer makes: an `others` kind past START, a step
        // above 7.2's 3, a check both passed and not applicable.
        ("others_kind_final", other_kind, "an other record's kind out of range"),
        ("incident_step_4", step_4, "a key's incident step out of range"),
        (
            "verdict_passed_and_na",
            verdict(Verdict { na: Verdict::CHECK_DAY, ..ok }),
            "a verdict's check both passed and not applicable",
        ),
    ]
}

/// Logs of framed records: a version 2 frame between version 1 frames, a
/// torn tail, and a bad frame mid-file.
fn logs() -> Vec<(&'static str, Vec<u8>)> {
    let f = |name: &str| archive::frame(&bytes_of(name));
    let v2 = archive::frame(&unknown()[0].1);
    let between = [f("slots_own_day"), v2, f("roster")].concat();
    let checked = f("checked_passed");
    let torn = [f("votes"), f("final"), checked[..checked.len() - 3].to_vec()].concat();
    let mut bad = f("final");
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let mid = [f("checked_passed"), bad, f("start")].concat();
    // A good frame whose record doesn't decode: damage the same way.
    let undecodable = [f("checked_passed"), archive::frame(&refused()[3].1), f("roster")].concat();
    // A good frame of an empty record: no kind, damage too.
    let empty = [f("checked_passed"), archive::frame(&[]), f("roster")].concat();
    vec![
        ("version_2_between", between),
        ("torn_tail", torn),
        ("bad_frame_mid_file", mid),
        ("frame_not_a_record", undecodable),
        ("empty_record", empty),
    ]
}

/// A log read as the node reads it: each frame's offset and what it held.
fn read_log(bytes: &[u8]) -> Vec<Json> {
    let mut out = Vec::new();
    let mut at = 0;
    loop {
        match archive::read_frame(bytes, at) {
            Ok(None) => {
                out.push(json!({"at": at, "read": "end"}));
                return out;
            }
            Ok(Some((record, next))) => {
                out.push(match archive::decode(record) {
                    Ok(Decoded::Record(r)) => {
                        json!({"at": at, "read": "record", "kind": r.kind(), "day": r.head().day})
                    }
                    Ok(Decoded::Unknown { kind, version }) => {
                        json!({"at": at, "read": "unknown", "kind": kind, "version": version})
                    }
                    Err(Bad(why)) => json!({"at": at, "read": "damage", "why": why, "next": next}),
                });
                at = next;
            }
            Err(Bad(why)) => match archive::resync(bytes, at) {
                Some(next) => {
                    out.push(json!({"at": at, "read": "damage", "why": why, "next": next}));
                    at = next;
                }
                None => {
                    out.push(json!({"at": at, "read": "torn tail", "why": why}));
                    return out;
                }
            },
        }
    }
}

fn split_json(s: &AwardSplit) -> Json {
    json!({"amount": s.amount.to_string(), "total": s.total.to_string(), "cutRemainder": s.cut_remainder.to_string(), "cutKey": hex(&s.cut_key)})
}

/// A record's fields as the vectors state them: u128 values as decimal
/// strings, 32-byte values and codes as 0x hex.
fn fields(r: &Record) -> Json {
    let h = r.head();
    let body = match r {
        Record::Slots(_, s) => json!({
            "slot": s.slot,
            "proposer": s.proposer.map(|p| json!({"keyId": hex(&p.key_id), "credited": p.credited})),
            "weights": s.weights.iter().map(|(x, w)| json!({"slot": x, "W": w})).collect::<Vec<_>>(),
            "whole": s.whole.iter().map(|(e, w)| json!({"epoch": e, "W": w})).collect::<Vec<_>>(),
            "draws": s.draws.iter().map(|d| json!({
                "epoch": d.epoch, "firstSlot": d.first_slot, "slotsPerEpoch": d.slots_per_epoch,
                "n": d.n, "k": d.k, "seed": hex(&d.seed),
            })).collect::<Vec<_>>(),
            "done": s.done,
            "switch": s.switch,
            "unpaid": s.unpaid.iter().map(|(d, key)| json!({"day": d, "keyId": hex(key)})).collect::<Vec<_>>(),
            "others": s.others.iter().map(|(k, d)| json!({"kind": k, "day": d})).collect::<Vec<_>>(),
        }),
        Record::Votes(_, v) => json!({
            "groups": v.groups.iter().map(|g| json!({
                "slot": g.slot,
                "votes": g.votes.iter().map(|x| json!({"index": x.index, "flags": x.flags})).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "wide": v.wide.iter().map(|x| json!({"slot": x.slot, "index": x.index, "w": x.w, "earned": x.earned})).collect::<Vec<_>>(),
        }),
        Record::Roster(_, c) => json!({
            "rosterRoot": hex(&c.roster_root), "W": c.w, "accounts": c.accounts,
            "entries": c.entries.iter().map(|e| json!({
                "keyId": hex(&e.key_id), "account": hex(&e.account), "weight": e.weight,
                "code": hex(&e.code), "flags": e.flags,
            })).collect::<Vec<_>>(),
        }),
        Record::Start(_, d) => json!({
            "walkFirst": d.walk_first, "walkLast": d.walk_last, "currency": hex(&d.currency),
            "issuance": d.issuance.to_string(), "returned": d.returned.to_string(),
            "slots": d.slots.to_string(), "voteTotal": d.vote_total.to_string(),
            "issuedBefore": d.issued_before.to_string(), "poolBefore": d.pool_before.to_string(),
            "paidIssue": d.paid_issue.to_string(), "paidReturn": d.paid_return.to_string(),
            "splits": [split_json(&d.splits.proposer_issue), split_json(&d.splits.voter_issue),
                       split_json(&d.splits.proposer_return), split_json(&d.splits.voter_return)],
            "keys": d.keys.iter().map(|x| json!({
                "keyId": hex(&x.key_id), "account": hex(&x.account), "index": x.index,
                "blocks": x.blocks, "votes": x.votes.to_string(), "incident": x.incident,
            })).collect::<Vec<_>>(),
        }),
        Record::Final(_, f) => json!({
            "roots": f.roots.iter().map(|(x, root)| json!({"height": x, "root": hex(root)})).collect::<Vec<_>>(),
            "contiguousTo": f.contiguous_to,
        }),
        Record::Checked(_, v) => json!({"seq": v.seq, "passed": v.passed, "na": v.na, "walk": v.walk, "by": v.by}),
    };
    json!({"kind": r.kind(), "version": archive::VERSION, "day": h.day, "root": hex(&h.root), "height": h.height, "body": body})
}

const VECTORS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/archive/v1.json");

fn vectors() -> Json {
    json!({
        "about": "The awards archive's records, version 1: chain-exec's archive module writes and reads them, and the node's logs keep them framed. Synthetic keys and accounts. `record` is a record's bytes and `frame` its frame; `fields` what it decodes to, u128 values as decimal strings. `unknown` decode as Unknown, `refused` don't decode, each with decode's reason, and `logs` are framed records read from offset 0, each frame's offset and what it held. chain-exec's tests/archive.rs builds this file (WRITE_ARCHIVE_VECTORS=1) and reads it back.",
        "version": archive::VERSION,
        "records": samples().iter().map(|(name, r)| {
            let b = archive::encode(r);
            json!({"name": name, "record": hex(&b), "frame": hex(&archive::frame(&b)), "fields": fields(r)})
        }).collect::<Vec<_>>(),
        "unknown": unknown().iter().map(|(name, b)| json!({"name": name, "record": hex(b), "kind": b[0], "version": b[1]})).collect::<Vec<_>>(),
        "refused": refused().iter().map(|(name, b, why)| json!({"name": name, "record": hex(b), "why": why})).collect::<Vec<_>>(),
        "logs": logs().iter().map(|(name, b)| json!({"name": name, "log": hex(b), "reads": read_log(b)})).collect::<Vec<_>>(),
    })
}

#[test]
fn the_golden_vectors_are_this_builds() {
    let built = vectors();
    if std::env::var("WRITE_ARCHIVE_VECTORS").is_ok_and(|v| v == "1") {
        let text = serde_json::to_string_pretty(&built).unwrap() + "\n";
        std::fs::create_dir_all(std::path::Path::new(VECTORS).parent().unwrap()).unwrap();
        std::fs::write(VECTORS, text).unwrap();
    }
    let file: Json = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    assert_eq!(file, built, "vectors/archive/v1.json is not what this build writes");
}

/// The file alone, as the node reads it: every record decodes to its
/// fields and back to its bytes, frames as its frame; every unknown
/// record is Unknown; every refused one is refused for its reason; every
/// log reads as stated.
#[test]
fn the_golden_vectors_read_back() {
    let file: Json = serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap();
    let bytes = |v: &Json| unhex(v.as_str().unwrap()).unwrap();
    let records = file["records"].as_array().unwrap();
    assert_eq!(records.len(), samples().len());
    for v in records {
        let b = bytes(&v["record"]);
        let Ok(Decoded::Record(r)) = archive::decode(&b) else { panic!("{} doesn't decode", v["name"]) };
        assert_eq!(fields(&r), v["fields"], "{}", v["name"]);
        assert_eq!(archive::encode(&r), b, "{}", v["name"]);
        assert_eq!(hex(&archive::frame(&b)), v["frame"].as_str().unwrap(), "{}", v["name"]);
        let f = bytes(&v["frame"]);
        assert_eq!(archive::read_frame(&f, 0), Ok(Some((&b[..], f.len()))));
    }
    let kinds: Vec<u64> = records.iter().map(|v| v["fields"]["kind"].as_u64().unwrap()).collect();
    assert!((0x41..=0x46).all(|x| kinds.contains(&x)), "every kind has a vector");
    assert!(records.iter().any(|v| v["fields"]["body"]["unpaid"].as_array().is_some_and(|u| u.len() > 1)));
    for v in file["unknown"].as_array().unwrap() {
        let (kind, version) = (v["kind"].as_u64().unwrap() as u8, v["version"].as_u64().unwrap() as u8);
        assert_eq!(archive::decode(&bytes(&v["record"])), Ok(Decoded::Unknown { kind, version }), "{}", v["name"]);
    }
    for v in file["refused"].as_array().unwrap() {
        let why = v["why"].as_str().unwrap();
        assert_eq!(archive::decode(&bytes(&v["record"])).map_err(|b| b.0), Err(why), "{}", v["name"]);
    }
    for v in file["logs"].as_array().unwrap() {
        assert_eq!(Json::from(read_log(&bytes(&v["log"]))), v["reads"], "{}", v["name"]);
    }
}

#[test]
fn every_record_round_trips() {
    for (name, r) in samples() {
        let b = archive::encode(&r);
        assert_eq!(archive::decode(&b), Ok(Decoded::Record(r)), "{name}");
    }
    // The header's offsets: kind, version, day, root, height.
    let b = bytes_of("final");
    assert_eq!((b[0], b[1]), (kind::FINAL, 1));
    assert_eq!(b[2..6], (N0 + 1).to_be_bytes());
    assert_eq!(b[6..38], k(0xF1));
    assert_eq!(b[38..46], 120u64.to_be_bytes());
    assert_eq!(b.len(), archive::HEAD_LEN + 4 + 3 * 40 + 8);
}

#[test]
fn decode_refuses_out_of_range_and_says_why() {
    for (name, b, why) in refused() {
        assert_eq!(archive::decode(&b), Err(Bad(why)), "{name}");
    }
    // Past 64 MiB: refused before its header is read.
    let mut big = bytes_of("final");
    big.resize(archive::MAX_RECORD + 1, 0);
    assert_eq!(archive::decode(&big), Err(Bad("a record past the format's size")));
}

#[test]
fn a_kind_or_version_this_build_doesnt_know_is_unknown() {
    for (name, b) in unknown() {
        assert_eq!(archive::decode(&b), Ok(Decoded::Unknown { kind: b[0], version: b[1] }), "{name}");
    }
    for kind in [0x00, 0x40, 0x47, 0xff] {
        assert_eq!(archive::decode(&[kind, 1]), Ok(Decoded::Unknown { kind, version: 1 }));
    }
    for version in [0, 2, 0xff] {
        assert_eq!(archive::decode(&[kind::SLOTS, version]), Ok(Decoded::Unknown { kind: kind::SLOTS, version }));
    }
    // A known kind and version too short for its header is bad, not
    // unknown.
    assert_eq!(archive::decode(&[kind::CHECKED, 1]), Err(Bad("a record shorter than its header")));
}

#[test]
fn frames_read_back_and_a_bad_frame_resyncs_or_ends_the_log() {
    let reads = |name: &str| read_log(&logs().into_iter().find(|l| l.0 == name).unwrap().1);
    let f = |name: &str| archive::frame(&bytes_of(name)).len();
    let v2 = archive::frame(&unknown()[0].1).len();
    let (a, b) = (f("slots_own_day"), f("slots_own_day") + v2);
    assert_eq!(
        reads("version_2_between"),
        [
            json!({"at": 0, "read": "record", "kind": kind::SLOTS, "day": N0 + 2}),
            json!({"at": a, "read": "unknown", "kind": kind::SLOTS, "version": 2}),
            json!({"at": b, "read": "record", "kind": kind::ROSTER, "day": N0 + 3}),
            json!({"at": b + f("roster"), "read": "end"}),
        ]
    );
    let t = f("votes") + f("final");
    assert_eq!(reads("torn_tail")[2], json!({"at": t, "read": "torn tail", "why": "a frame's checksum cut short"}));
    let m = f("checked_passed");
    assert_eq!(
        reads("bad_frame_mid_file")[1..],
        [
            json!({"at": m, "read": "damage", "why": "a frame that fails its checksum", "next": m + f("final")}),
            json!({"at": m + f("final"), "read": "record", "kind": kind::START, "day": N0}),
            json!({"at": m + f("final") + f("start"), "read": "end"}),
        ]
    );
    let r = reads("frame_not_a_record");
    assert_eq!((r[1]["read"].as_str(), r[2]["read"].as_str()), (Some("damage"), Some("record")));
    let (c, e) = (f("checked_passed"), archive::frame(&[]).len());
    assert_eq!(
        reads("empty_record")[1..3],
        [
            json!({"at": c, "read": "damage", "why": "a record shorter than its kind and version", "next": c + e}),
            json!({"at": c + e, "read": "record", "kind": kind::ROSTER, "day": N0 + 3}),
        ]
    );
    // read_frame's own refusals.
    let fr = archive::frame(&bytes_of("checked_passed"));
    assert_eq!(archive::read_frame(&fr, fr.len()), Ok(None));
    assert_eq!(archive::read_frame(&fr[..3], 0), Err(Bad("a frame's length cut short")));
    assert_eq!(archive::read_frame(&fr[..fr.len() - 1], 0), Err(Bad("a frame's checksum cut short")));
    let mut long = fr.clone();
    long[..4].copy_from_slice(&(archive::MAX_RECORD as u32 + 1).to_be_bytes());
    assert_eq!(archive::read_frame(&long, 0), Err(Bad("a frame longer than any record")));
    // A frame at an offset inside the bytes, and resync from before it.
    let two = [vec![0xEE; 7], fr.clone()].concat();
    assert_eq!(archive::read_frame(&two, 7), Ok(Some((&bytes_of("checked_passed")[..], two.len()))));
    assert_eq!(archive::resync(&two, 0), Some(7));
    assert_eq!(archive::resync(&two, 7), None);
    assert_eq!(archive::resync(&two, two.len()), None);
    assert_eq!(archive::resync(&two, usize::MAX), None);
}

// ------------------------------------------------------------- reading

#[test]
fn final_chain_is_a_union_by_height() {
    let f =
        |roots: &[(u64, u8)]| FinalRoots { roots: roots.iter().map(|&(h, r)| (h, k(r))).collect(), contiguous_to: 0 };
    let (a, b) = (f(&[(0, 0xA0), (1, 0xA1)]), f(&[(1, 0xA1), (2, 0xA2), (4, 0xA4)]));
    let c = archive::final_chain(&[&a, &b]).unwrap();
    assert_eq!(c.contiguous_to(), Some(2));
    assert_eq!(
        (c.is_final(1, &k(0xA1)), c.is_final(1, &k(0xB1)), c.is_final(3, &k(0xA3))),
        (Some(true), Some(false), None)
    );
    assert_eq!(c.root(4), Some(&k(0xA4)));
    // A repair's repeat agrees; another root at a height is damage.
    let two = f(&[(2, 0xB2)]);
    assert_eq!(archive::final_chain(&[&a, &b, &a]).unwrap(), c);
    assert_eq!(archive::final_chain(&[&a, &b, &two]), Err(archive::Damage { height: 2, roots: [k(0xA2), k(0xB2)] }));
    // Without height 0 nothing is contiguous.
    assert_eq!(archive::final_chain(&[&b]).unwrap().contiguous_to(), None);
    assert_eq!(archive::final_chain(&[]).unwrap().contiguous_to(), None);
}

#[test]
fn missing_names_what_a_final_block_lacks() {
    let e = N0 + 2;
    let at = |r: u8, day: u32| Head { day, root: k(r), height: 0 };
    let own = |others: Vec<(u8, u32)>| Slots { proposer: Some(Proposer::default()), others, ..Slots::default() };
    // r1's own SLOTS lists a VOTES the logs hold and a ROSTER they don't;
    // r2's SLOTS of `e` is a gap's, not its own; r3 has none; r4's own
    // SLOTS is not final.
    let (h1, h2, h4) = (at(1, e), at(2, e), at(4, e));
    let s1 = own(vec![(kind::VOTES, e), (kind::ROSTER, e + 1)]);
    let (s2, s4) = (Slots::default(), own(vec![(kind::VOTES, e)]));
    let slots = [(&h1, &s1), (&h2, &s2), (&h4, &s4)];
    let has = |kd: u8, root: &B32, d: u32| (kd, *root, d) == (kind::VOTES, k(1), e);
    let finals = [(k(1), 10), (k(2), 11), (k(3), 12)];
    assert_eq!(
        archive::missing(e, &finals, &slots, &has),
        [(kind::ROSTER, k(1), e + 1), (kind::SLOTS, k(2), e), (kind::SLOTS, k(3), e)]
    );
    // A SLOTS of another day doesn't stand in.
    let h5 = at(5, e + 1);
    let s5 = own(vec![]);
    assert_eq!(archive::missing(e, &[(k(5), 13)], &[(&h5, &s5)], &has), [(kind::SLOTS, k(5), e)]);
    assert!(archive::missing(e, &[(k(1), 10)], &slots, &|_, _, _| true).is_empty());
}

#[test]
fn writers_in_force_and_passes() {
    assert_eq!(archive::writers_of(N0 + 5, N0 + 7), N0 + 4..=N0 + 7);
    assert_eq!(archive::writers_of(N0 + 5, N0 + 3), N0 + 4..=N0 + 5);
    assert_eq!(archive::writers_of(0, 0), 0..=0);
    let v = |seq, passed| Verdict { seq, passed, na: 0, walk: 0, by: 1 };
    let (a, b, c, d) = (v(1, 0x0F), v(3, 0x01), v(2, 0x0F), v(3, 0x0F));
    assert_eq!(archive::in_force(&[&a, &b, &c]), Some(&b));
    // Of two with one seq, the later in the log.
    assert!(std::ptr::eq(archive::in_force(&[&a, &b, &d]).unwrap(), &d));
    assert_eq!(archive::in_force(&[]), None);
    let p = |passed, na| Verdict { passed, na, ..a }.passes();
    assert!(p(0x0F, 0) && p(0x03, 0x0C) && p(0, 0x0F));
    // A check missing, one both passed and not applicable, a bit past the
    // four: fails closed.
    assert!(!p(0x07, 0) && !p(0x0F, 0x01) && !p(0x0F, 0x10) && !p(0x1F, 0));
}

/// Day N0 + 1 of a walk: D 1,000 and Q 90, halved at 2,000 bps; 16 slots,
/// K1 2 blocks and w 30, K2 1 block and w 70, K3 1 block and w 20 at
/// incident step 2; T_v 150.
fn a_day() -> DayRecord {
    use chain_econ::daily::{halves, make_split};
    let (dp, dv) = halves(1_000, 2_000).unwrap();
    let (qp, qv) = halves(90, 2_000).unwrap();
    let (wp, wv) = ([(k(1), 2), (k(2), 1)], [(k(1), 30), (k(2), 70)]);
    let splits = Splits {
        proposer_issue: make_split(dp, &wp, 16).unwrap(),
        voter_issue: make_split(dv, &wv, 150).unwrap(),
        proposer_return: make_split(qp, &wp, 16).unwrap(),
        voter_return: make_split(qv, &wv, 150).unwrap(),
    };
    let key = |b: u8, blocks, votes, incident| KeyRow {
        key_id: k(b),
        account: k(0xA0 | b),
        index: 0,
        blocks,
        votes,
        incident,
    };
    let mut day = DayRecord {
        walk_first: N0 + 1,
        walk_last: N0 + 2,
        currency: k(0xCC),
        issuance: 1_000,
        returned: 90,
        slots: 16,
        vote_total: 150,
        splits,
        keys: vec![key(1, 2, 30, 0), key(2, 1, 70, 0), key(3, 1, 20, 2)],
        ..DayRecord::default()
    };
    for i in 0..3 {
        let x = archive::shares(&day, i).unwrap();
        day.paid_issue += x.proposer_issued + x.voter_issued;
        day.paid_return += x.proposer_returned + x.voter_returned;
    }
    day
}

#[test]
fn shares_are_the_settles_and_not_issued_adds_up() {
    use chain_econ::daily::share;
    let day = a_day();
    let sp = &day.splits;
    let want = |b: u8, blocks: u128, votes: u128| AwardParts {
        proposer_issued: share(&sp.proposer_issue, &k(b), blocks).unwrap(),
        voter_issued: share(&sp.voter_issue, &k(b), votes).unwrap(),
        proposer_returned: share(&sp.proposer_return, &k(b), blocks).unwrap(),
        voter_returned: share(&sp.voter_return, &k(b), votes).unwrap(),
    };
    let (s1, s2) = (archive::shares(&day, 0).unwrap(), archive::shares(&day, 1).unwrap());
    assert_eq!((s1, s2), (want(1, 2, 30), want(2, 1, 70)));
    assert!(s1.proposer_issued > 0 && s2.voter_returned > 0);
    // An excluded key's are 0; a key past the list is refused.
    assert_eq!(archive::shares(&day, 2).unwrap(), AwardParts::default());
    assert_eq!(archive::shares(&day, 3), Err(ArchiveError::Record("a key past its day's list")));
    // K2's share unpaid.
    let d = N0 + 1;
    let unpaid = std::collections::BTreeSet::from([(d, k(2)), (d, k(3)), (d + 1, k(1))]);
    let n = archive::not_issued(d, &day, &unpaid).unwrap();
    let issue = |x: &AwardParts| x.proposer_issued + x.voter_issued;
    let back = |x: &AwardParts| x.proposer_returned + x.voter_returned;
    assert_eq!(
        n,
        archive::NotIssued {
            blocks: sp.proposer_issue.amount - s1.proposer_issued - s2.proposer_issued,
            votes: sp.voter_issue.amount - s1.voter_issued - s2.voter_issued,
            unpaid: issue(&s2),
            returns_kept: 90 - back(&s1),
        }
    );
    assert_eq!(day.issuance - (day.paid_issue - n.unpaid), n.blocks + n.votes + n.unpaid);
    assert_eq!(archive::unpaid_shares(&[(d, &day)], &unpaid), Ok((issue(&s2), back(&s2))));
    assert_eq!(archive::unpaid_shares(&[(d + 1, &day)], &unpaid), Ok((issue(&s1), back(&s1))));
    let none = std::collections::BTreeSet::new();
    let n = archive::not_issued(d, &day, &none).unwrap();
    assert_eq!((n.unpaid, n.returns_kept), (0, 90 - back(&s1) - back(&s2)));
    // The walk's pairs: its own-day SLOTS' lists together.
    let s = |pairs: &[(u32, u8)]| Slots { unpaid: pairs.iter().map(|&(d, b)| (d, k(b))).collect(), ..Slots::default() };
    let (a, b) = (s(&[(d, 2), (d, 3)]), s(&[(d, 2), (d + 1, 1)]));
    assert_eq!(archive::unpaid_set(&[&a, &b]), unpaid);
}

/// A roster of eight: weights 1 to 8, W 36.
fn roster8() -> RosterCopy {
    let rows = (0..8u8).map(|i| RosterRow { key_id: k(0x10 + i), weight: u64::from(i) + 1, ..RosterRow::default() });
    RosterCopy { roster_root: k(0x5A), w: 36, accounts: 8, entries: rows.collect() }
}

#[test]
fn a_days_slots_and_vote_total() {
    let sc = sched();
    assert_eq!((archive::day_slots(&sc, N0), archive::day_slots(&sc, N0 + 3)), (Some(16), Some(16)));
    assert_eq!(archive::day_slots(&sc, N0 - 1), Some(0));
    let r = roster8();
    // A later day: four epochs of W.
    assert_eq!(archive::vote_total_at_end(&sc, N0 + 1, &r, None), Some(4 * 36));
    // The day of slot 0: less W_0, slot 0's committees in epoch 0's draw.
    let d0 = Draw { epoch: 0, first_slot: 0, slots_per_epoch: 4, n: 8, k: 1, seed: k(7) };
    let slot0 = d0.epoch_draw(N0).committees()[0].concat();
    assert!(!slot0.is_empty());
    let w0: u128 = slot0.iter().map(|&i| u128::from(r.entries[i as usize].weight)).sum();
    assert_eq!(archive::vote_total_at_end(&sc, N0, &r, Some(&d0)), Some(4 * 36 - w0));
    assert_eq!(archive::vote_total_at_end(&sc, N0, &r, None), None);
    assert_eq!(archive::vote_total_at_end(&sc, N0, &r, Some(&Draw { epoch: 1, ..d0 })), None);
    assert_eq!(archive::vote_total_at_end(&sc, N0 - 1, &r, None), Some(0));
    // A member past the roster.
    let short = RosterCopy { entries: r.entries[..2].to_vec(), ..r.clone() };
    assert_eq!(archive::vote_total_at_end(&sc, N0, &short, Some(&d0)), None);
}

#[test]
fn rates_of_a_settled_and_an_open_day() {
    let day = a_day();
    let r = archive::Rates::of_day(&day);
    let (d_p, d_v) = (day.splits.proposer_issue.amount, day.splits.voter_issue.amount);
    assert_eq!(r, archive::Rates { d: 1_000, d_p, d_v, t_p: 16, t_v: 150 });
    assert_eq!((r.d_p, r.d_v), (200, 800));
    assert_eq!((r.per_block(), r.per_vote(30), r.per_vote(0)), (12, 160, 0));
    let none = archive::Rates { t_p: 0, t_v: 0, ..r };
    assert_eq!((none.per_block(), none.per_vote(30)), (0, 0));
    // An open day: before issuanceStartDay D is 0; from it, the start's D.
    let sc = sched();
    let rules = sc.rules_at(0).unwrap().clone();
    let ro = roster8();
    let open = |day: u32, issued: u128| archive::Rates::open(&sc, day, issued, &ro, None);
    assert_eq!(open(N0 + 1, 0), Some(archive::Rates { t_p: 16, t_v: 4 * 36, ..archive::Rates::default() }));
    let s = rules.issuance_start_day;
    let d = chain_econ::daily::issuance(s, s + 2, 5).unwrap();
    let (dp, dv) = chain_econ::daily::halves(d, rules.proposer_share_bps).unwrap();
    assert!(d > 0);
    assert_eq!(open(s + 2, 5), Some(archive::Rates { d, d_p: dp, d_v: dv, t_p: 16, t_v: 4 * 36 }));
}

#[test]
fn check_walk_and_check_issued_on_their_own() {
    use std::collections::BTreeSet;
    let one = a_day();
    let two = DayRecord { issued_before: one.issued_before + one.paid_issue, ..one.clone() };
    let days = [(N0 + 1, &one), (N0 + 2, &two)];
    let none = BTreeSet::new();
    let paid = |b: u8, d: &DayRecord| (k(0xA0 | b), k(b), archive::shares(d, usize::from(b - 1)).unwrap());
    // An own bucket's unit pays no award; K3, which an incident
    // excluded, has none.
    let own = (k(0xA9), [0; 32], AwardParts::default());
    let units = [paid(1, &one), paid(2, &one), paid(1, &two), paid(2, &two), own];
    archive::check_walk(&days, &none, &units).unwrap();
    // One unit short, or a day's START missing, out of order or of
    // another walk.
    assert_eq!(archive::check_walk(&days, &none, &units[1..]).unwrap_err().check, "check_walk");
    let walk = |ds: &[(u32, &DayRecord)]| archive::check_walk(ds, &none, &units).unwrap_err().what;
    let other = DayRecord { walk_last: N0 + 3, ..two.clone() };
    let backwards = DayRecord { walk_last: N0, ..one.clone() };
    assert!(walk(&[(N0 + 1, &backwards)]).contains("START days"));
    let swapped = [days[1], days[0]];
    let skips = [(N0 + 1, &one), (N0 + 3, &two)];
    let mixed = [(N0 + 1, &one), (N0 + 2, &other)];
    for ds in [&days[..1], &swapped[..], &[][..], &skips[..], &mixed[..]] {
        assert!(walk(ds).contains("START days"), "{ds:?}");
    }
    // K2's day N0 + 2 unpaid: its units paid one day less.
    let unpaid = BTreeSet::from([(N0 + 2, k(2))]);
    let short = [paid(1, &one), paid(2, &one), paid(1, &two)];
    archive::check_walk(&days, &unpaid, &short).unwrap();
    // check_issued: the walk after links to this one.
    let lost = archive::unpaid_shares(&days, &unpaid).unwrap().0;
    let next_first = DayRecord {
        walk_first: N0 + 3,
        walk_last: N0 + 3,
        issued_before: one.issued_before + one.paid_issue + two.paid_issue - lost,
        ..one.clone()
    };
    let next = [(N0 + 3, &next_first)];
    let walks = [Walk { days: &days, unpaid: &unpaid }, Walk { days: &next, unpaid: &none }];
    let end = next_first.issued_before + next_first.paid_issue;
    let cur = one.currency;
    archive::check_issued(&walks, Some(one.issued_before), Some((cur, end))).unwrap();
    let err = |b: Option<u128>, now: Option<(B32, u128)>| archive::check_issued(&walks, b, now).unwrap_err().what;
    assert!(err(Some(one.issued_before + 1), None).contains("walks before give"));
    assert!(err(None, Some((cur, end + 1))).contains("Asset.issued is"));
    // Asset.issued of another currency than the newest walk's: finality
    // past the switch's slot with $fake6529's walk the newest final.
    assert!(err(None, Some((k(0xDD), end))).contains("for a walk that settles"));
    // Without the unpaid set, the link breaks.
    let walks2 = [Walk { days: &days, unpaid: &none }, walks[1]];
    assert!(archive::check_issued(&walks2, None, None).is_err());
    // The first walk of another currency, $6529's after the switch, starts
    // at an issued of 0.
    let switched = DayRecord { currency: k(0xDD), issued_before: 0, ..next_first.clone() };
    let after = [(N0 + 3, &switched)];
    let walks3 = [walks[0], Walk { days: &after, unpaid: &none }];
    archive::check_issued(&walks3, None, Some((k(0xDD), switched.paid_issue))).unwrap();
    let not_zero = DayRecord { issued_before: 1, ..switched.clone() };
    let after = [(N0 + 3, &not_zero)];
    let walks4 = [walks[0], Walk { days: &after, unpaid: &none }];
    let e = archive::check_issued(&walks4, None, None).unwrap_err().what;
    assert!(e.contains("issued_before 1 but the walks before give 0"), "{e}");
}
