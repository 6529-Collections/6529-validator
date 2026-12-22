//! The awards archive over a running chain: a section 8 World on the
//! logs' clock (four 6-hour slots a day, two to an epoch), every block's
//! records from `archive::of_block`, written and read back as bytes, then
//! the checks on them. The run holds:
//! - a gap, no block at slots 10 to 13, that makes a walk of two days
//!   (N0 + 1 and N0 + 2) and whole epochs 5 and 6, with votes for epoch
//!   6's slots coming in the block after it (a gap-epoch vote); and a
//!   second gap, slots 29 to 35, over two midnights and two roster fixes,
//!   ending at a day's first slot;
//! - an incident: an account's period covers N0 + 1 when the walk
//!   starts, so the start excludes it there, and a write after the
//!   walk's first unit joins it, so its keys' shares of N0 + 2 go unpaid
//!   (7.2, the draft rules lines 46512-46542, vector
//!   midWalkIncidentLog);
//! - an account change: g1's wallet binds to an identity P mid-day, so
//!   its keys' weight that day stays with g1's KeyDay, and the next day's
//!   is P's (7.2, lines 46380-46385 and 46669-46670).
//!
//! Every walk passes check_day, check_walk and check_issued; FINAL over
//! the blocks gives a final chain with nothing missing; and a changed
//! record, unit or link fails the check that holds it.
//!
//! The same chain run again from its genesis gives the same bytes: run as
//! a node keeping up runs it, each block's slot processing at once
//! (`slot::run`), or as a node catching up runs it, a gap advanced a day
//! at a time in the background (`slot::advance` over one `Progress`), which
//! weighs each gap day's last epoch slot by slot where one run adds it
//! whole (`of_block`'s one-shot form). And a backfill's replay from
//! genesis, past the final block, gives the bytes the live writer and the
//! reconcile wrote for every key they hold, and the keys they lost
//! (BACKFILL-DESIGN's check 5).

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::archive::{
    self, BlockFacts, DayRecord, Decoded, FinalRoots, GroupVote, Head, Record, RosterCopy, Slots, Votes, Walk,
};
use chain_exec::consensus::slot::{self, Committed, Later, Progress, SlotRan};
use chain_exec::settle::{AwardParts, Ran};
use chain_exec::typed::{self, Asset, KeyDay, Principal};
use chain_state::{keys, records};
use chain_tx::hash::{keccak256, B32, ZERO32};
use chain_tx::ids::asset_fake6529;
use world::*;

/// A genesis account: its wallet's label, its keys and shares, its weight.
type Genesis = (&'static str, Vec<(usize, u16)>, u64);

/// The genesis world's seven accounts (spec_gap's).
fn genesis() -> Vec<Genesis> {
    vec![
        ("g1", vec![(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2", vec![(3, 1), (4, 1)], 200),
        ("g3", vec![(5, 1), (6, 3)], 150),
        ("g4", vec![(7, 1)], 150),
        ("g5", vec![(8, 1), (9, 1)], 100),
        ("g6", vec![(10, 1)], 100),
        ("g7", vec![(11, 1)], 100),
    ]
}

fn issued(w: &World) -> u128 {
    typed::get::<Asset, _>(&w.s, &keys::asset(&asset_fake6529())).unwrap().issued
}

/// The accounts whose KeyDays day `d` holds, with how many keys each.
fn earners(w: &World, d: u32) -> BTreeMap<B32, usize> {
    let mut out = BTreeMap::new();
    for k in w.keys.iter() {
        let at = keys::key_day(d, &k.key_id);
        if records::exists(&w.s, &at).unwrap() {
            *out.entry(typed::get::<KeyDay, _>(&w.s, &at).unwrap().account).or_default() += 1;
        }
    }
    out
}

/// A block's records, as the node's writer gets them: `of_block` over its
/// `Applied` parts, each record encoded and decoded back.
fn kept(b: &BlockOut, w: &World) -> Vec<Record> {
    let slots = SlotRan {
        weights: b.weights.clone(),
        whole: b.whole.clone(),
        draws: b.draws.clone(),
        switch: b.switch.clone(),
        ..SlotRan::default()
    };
    let f = BlockFacts {
        root: b.root,
        height: b.height,
        slot: b.slot,
        parent_slot: b.parent_slot,
        proposer: &b.proposer,
        slots: &slots,
        fixes: &b.fixes,
        first: &b.first,
        earned: &b.earned,
        start: b.system.settle.start.as_ref(),
        done: b.system.settle.chunks.done,
        units: &b.system.settle.chunks.ran,
    };
    archive::of_block(&f, &w.sched).unwrap().iter().map(round).collect()
}

fn round(r: &Record) -> Record {
    match archive::decode(&archive::encode(r)) {
        Ok(Decoded::Record(x)) => x,
        other => panic!("a record that doesn't read back: {other:?}"),
    }
}

/// The run: the world after it, every record in the order written, each
/// block's units, Asset.issued at the anchor, and the run's events; and
/// each block as it ran, with the records it gave.
struct Run {
    w: World,
    records: Vec<Record>,
    units: BTreeMap<u64, Vec<Ran>>,
    issued_at_anchor: u128,
    /// The account the incident covers, and P, the identity g1 binds to.
    incident: B32,
    p: B32,
    blocks: BTreeMap<u64, BlockOut>,
    by_block: BTreeMap<u64, Vec<Record>>,
}

/// The block slots: every slot to 9, none from 10 to 13, every slot to 28,
/// none from 29 to 35, then every slot to 48 (day N0 + 12).
fn slots() -> impl Iterator<Item = u64> {
    (1..=9).chain(14..=28).chain(36..=48)
}

/// How a block after a gap runs its slot processing: at once, as the block
/// comes (`slot::run`), or a gap day at a time ahead of it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Advance {
    Once,
    ByDays,
}

/// Slot processing from `w`'s head to `slot` as a node runs a gap in the
/// background: `slot::advance` a day at a time over one `Progress`, each
/// from a context at the day's last slot, then the block's checkpoints,
/// held for the block (`World::cached`), as spec_gap's
/// gapAdvanceIncremental runs it.
fn advance_by_days(w: &mut World, slot: u64) {
    let (parent, rosters, sched) = (w.s.copy_full(), w.rosters.clone(), w.sched.clone());
    let store = common::OneFork::new(&rosters, &parent);
    let committed = Committed::new(&parent, &store);
    let names = chain_exec::settle::EveryHolder;
    let head = w.head;
    let mut p = Progress::after(&ctx(slot, head, &sched, &committed, &names));
    let mut t = head.0;
    while t < slot {
        let d = sched.cycle_day(t + 1).unwrap();
        let end = (sched.slot_at_ms((d + 1) * chain_tx::rules::DAY_MS).unwrap() - 1).min(slot);
        let cx = ctx(end, head, &sched, &committed, &names);
        slot::advance(&mut w.s, &cx, &committed, &w.held, &w.seats, &[], Later::FAST, end, w.height + 1, &mut p)
            .unwrap();
        t = end;
    }
    let cx = ctx(slot, head, &sched, &committed, &names);
    let checkpoints = slot::checkpoints(&mut w.s, &cx).unwrap();
    w.cached = Some(p.ran.join(SlotRan { checkpoints, ..SlotRan::default() }));
}

fn run() -> Run {
    run_with(Advance::Once)
}

fn run_with(advance: Advance) -> Run {
    let nid = keccak256(b"awards archive world");
    let mut w = World::new(&log_rules(nid), test_keys());
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, wt)| (*l, k.clone(), *wt)).collect();
    let anchor = w.anchor(&at);
    let issued_at_anchor = issued(&w);
    let mut f = Fork::new(w, "aw-");
    let mut records = vec![round(&archive::of_fix(root("anchor"), 0, &anchor))];
    let (mut units, mut by_block) = (BTreeMap::new(), BTreeMap::new());
    let (mut incident, mut p) = (ZERO32, ZERO32);
    for s in slots() {
        if s == 14 {
            // After the gap, before the walk of N0 + 1 and N0 + 2 starts:
            // the account with the most keys earning on N0 + 2 takes a
            // period over N0 + 1, which the start reads.
            let on = earners(&f.w, N0 + 2);
            incident = *on.iter().max_by_key(|(_, n)| **n).map(|(a, _)| a).unwrap();
            chain_exec::awards::write_incident(&mut f.w.s, &incident, N0 + 1, N0 + 1, 1).unwrap();
            // The walk's start, outside the budget, and its first unit alone.
            f.w.budget = Some(1);
        }
        if s == 15 {
            // After the walk's first unit: a period from N0 + 3 joins the
            // one over N0 + 1, which covers u, the walk's first day, so
            // N0 + 2 is covered when the account's units run.
            chain_exec::awards::write_incident(&mut f.w.s, &incident, N0 + 3, N0 + 4, 1).unwrap();
        }
        if s == 23 {
            // Day N0 + 5, after its third block: g1's wallet binds to the
            // identity P, which then names its keys.
            p = id("principal P");
            let pr = Principal {
                kind: 1,
                status: 1,
                created_height: f.w.height,
                anchor: wallet("g1"),
                ..Principal::default()
            };
            typed::put(&mut f.w.s, &keys::principal(&p), &pr).unwrap();
            let height = f.w.height;
            chain_exec::bindings::bind(
                &mut f.w.s,
                &p,
                &wallet("g1"),
                1,
                cid_of(&wallet("g1")),
                N0 + 5,
                height,
                &asset_fake6529(),
            )
            .unwrap();
        }
        // The votes from the head's state, before any slot is run ahead.
        let items = f.items(s, None);
        if advance == Advance::ByDays && s > f.w.head.0 + 1 {
            advance_by_days(&mut f.w, s);
        }
        let b = f.w.block(s, &items, &[], &[], &format!("aw-{s}"));
        let rs = kept(&b, &f.w);
        records.extend(rs.iter().cloned());
        by_block.insert(s, rs);
        units.insert(s, b.system.settle.chunks.ran.clone());
        f.blocks.insert(s, b);
    }
    Run { w: f.w, records, units, issued_at_anchor, incident, p, blocks: f.blocks, by_block }
}

/// One walk's records: its START days with their days, its blocks' slots,
/// and its unpaid pairs.
struct WalkAt {
    days: Vec<(u32, DayRecord)>,
    blocks: Vec<u64>,
    unpaid: BTreeSet<(u32, B32)>,
}

impl Run {
    fn slots_of(&self, d: u32) -> Vec<(&Head, &Slots)> {
        self.records
            .iter()
            .filter_map(|r| match r {
                Record::Slots(h, s) if h.day == d => Some((h, s)),
                _ => None,
            })
            .collect()
    }

    fn votes_of(&self, d: u32) -> Vec<&Votes> {
        self.records
            .iter()
            .filter_map(|r| match r {
                Record::Votes(h, v) if h.day == d => Some(v),
                _ => None,
            })
            .collect()
    }

    /// The day's ROSTER: the last written.
    fn roster_of(&self, d: u32) -> &RosterCopy {
        self.records
            .iter()
            .rev()
            .find_map(|r| match r {
                Record::Roster(h, c) if h.day == d => Some(c),
                _ => None,
            })
            .unwrap()
    }

    /// The block slot of a root.
    fn slot_of(&self, root: &B32) -> u64 {
        slots().find(|s| root_label(*s) == *root).unwrap()
    }

    /// Each walk that finished, oldest first.
    fn walks(&self) -> Vec<WalkAt> {
        let mut out = Vec::new();
        for r in &self.records {
            let Record::Start(h, d) = r else { continue };
            if h.day != d.walk_first {
                continue;
            }
            let from = self.slot_of(&h.root);
            let days: Vec<(u32, DayRecord)> = self
                .records
                .iter()
                .filter_map(|x| match x {
                    Record::Start(hx, dx) if hx.root == h.root => Some((hx.day, dx.clone())),
                    _ => None,
                })
                .collect();
            // The block whose own-day SLOTS says the walk is done.
            let done = self.records.iter().find_map(|x| match x {
                Record::Slots(hx, s) if s.done == Some(d.walk_first) => Some(self.slot_of(&hx.root)),
                _ => None,
            });
            let Some(to) = done else { continue };
            let blocks: Vec<u64> = slots().filter(|s| (from..=to).contains(s)).collect();
            let own: Vec<&Slots> = self
                .records
                .iter()
                .filter_map(|x| match x {
                    Record::Slots(hx, s) if s.proposer.is_some() && blocks.contains(&self.slot_of(&hx.root)) => Some(s),
                    _ => None,
                })
                .collect();
            out.push(WalkAt { days, blocks, unpaid: archive::unpaid_set(&own) });
        }
        out
    }

    fn walk_units(&self, wa: &WalkAt) -> Vec<(B32, B32, AwardParts)> {
        wa.blocks.iter().flat_map(|s| archive::paid_units(&self.units[s])).collect()
    }
}

fn root_label(s: u64) -> B32 {
    root(&format!("aw-{s}"))
}

fn day_refs(w: &WalkAt) -> Vec<(u32, &DayRecord)> {
    w.days.iter().map(|(d, r)| (*d, r)).collect()
}

/// The epoch 0 draw, from the SLOTS of N0.
fn epoch0(r: &Run) -> Option<archive::Draw> {
    r.slots_of(N0).iter().flat_map(|(_, s)| s.draws.iter()).find(|d| d.epoch == 0).copied()
}

fn check_day_of(r: &Run, d: u32, day: &DayRecord) -> Result<(), archive::Mismatch> {
    let slots: Vec<&Slots> = r.slots_of(d).into_iter().map(|(_, s)| s).collect();
    archive::check_day(&r.w.sched, d, day, &slots, &r.votes_of(d), r.roster_of(d))
}

#[test]
fn every_walk_of_the_run_passes_the_checks() {
    let r = run();
    let walks = r.walks();
    let firsts: Vec<(u32, u32)> = walks.iter().map(|w| (w.days[0].0, w.days.last().unwrap().0)).collect();
    // Day N0 + 1's walk takes N0 + 2 as well: the gap's.
    assert!(firsts.contains(&(N0 + 1, N0 + 2)), "the walks: {firsts:?}");
    assert!(firsts.len() >= 8, "the walks: {firsts:?}");
    for wa in &walks {
        for (d, day) in &wa.days {
            check_day_of(&r, *d, day).unwrap_or_else(|m| panic!("{m}"));
        }
        archive::check_walk(&day_refs(wa), &wa.unpaid, &r.walk_units(wa)).unwrap_or_else(|m| panic!("{m}"));
    }
    let refs: Vec<Vec<(u32, &DayRecord)>> = walks.iter().map(day_refs).collect();
    let all: Vec<Walk<'_>> = walks.iter().zip(&refs).map(|(w, d)| Walk { days: d, unpaid: &w.unpaid }).collect();
    let under_way = chain_exec::awards::settle_cursor(&r.w.s).unwrap().under_way();
    let now = (!under_way).then(|| (asset_fake6529(), issued(&r.w)));
    archive::check_issued(&all, Some(r.issued_at_anchor), now).unwrap_or_else(|m| panic!("{m}"));
    // The walks issued something, and the last issued_before isn't the first.
    assert!(walks.last().unwrap().days[0].1.issued_before > r.issued_at_anchor);
}

#[test]
fn the_run_holds_its_events() {
    let r = run();
    let walks = r.walks();
    let gap = walks.iter().find(|w| w.days[0].0 == N0 + 1).unwrap();
    // The incident: the start excluded the account on N0 + 1 and counted it
    // on N0 + 2, whose shares then went unpaid.
    let row = |d: u32, a: &B32| {
        gap.days
            .iter()
            .find(|x| x.0 == d)
            .unwrap()
            .1
            .keys
            .iter()
            .filter(|k| k.account == *a)
            .map(|k| k.incident)
            .collect::<Vec<_>>()
    };
    assert!(!row(N0 + 1, &r.incident).is_empty() && row(N0 + 1, &r.incident).iter().all(|i| *i == 1));
    assert!(row(N0 + 2, &r.incident).iter().all(|i| *i == 0));
    let unpaid: Vec<&(u32, B32)> = gap.unpaid.iter().filter(|(d, _)| *d == N0 + 2).collect();
    assert!(!unpaid.is_empty(), "the join left no share of N0 + 2 unpaid");
    let refs = day_refs(gap);
    let (lost, _) = archive::unpaid_shares(&refs, &gap.unpaid).unwrap();
    assert!(lost > 0);
    // Each day's not_issued adds up: D less what was paid is blocks, votes
    // and the unpaid issue; Q less what was paid stays in the pool.
    for (d, day) in &gap.days {
        let n = archive::not_issued(*d, day, &gap.unpaid).unwrap();
        let (lost_issue, lost_back) = archive::unpaid_shares(&[(*d, day)], &gap.unpaid).unwrap();
        assert_eq!(day.issuance - (day.paid_issue - lost_issue), n.blocks + n.votes + n.unpaid);
        assert_eq!((n.unpaid, n.returns_kept), (lost_issue, day.returned - (day.paid_return - lost_back)));
    }
    // The gap's whole epochs 5 and 6, and votes for epoch 6's slots 12 and
    // 13 in block 14, earned.
    let s14 = r.slots_of(N0 + 3).into_iter().find(|(h, _)| h.root == root_label(14)).unwrap().1;
    assert!(s14.whole.iter().any(|(e, _)| *e == 6), "{:?}", s14.whole);
    let gap_votes: Vec<&GroupVote> = r
        .records
        .iter()
        .filter_map(|x| match x {
            Record::Votes(h, v) if h.root == root_label(14) => Some(v),
            _ => None,
        })
        .flat_map(|v| v.groups.iter().filter(|g| g.slot == 12 || g.slot == 13).flat_map(|g| g.votes.iter()))
        .collect();
    assert!(gap_votes.iter().any(|v| v.flags == GroupVote::COUNTED | GroupVote::EARNED), "{gap_votes:?}");
    // The account change: g1's keys' weight on N0 + 5 stays with g1's
    // KeyDay; on N0 + 6, P's.
    let g1 = account("g1");
    let key_of = |d: u32| -> BTreeSet<B32> {
        walks
            .iter()
            .flat_map(|w| w.days.iter())
            .filter(|x| x.0 == d)
            .flat_map(|x| x.1.keys.iter())
            .filter(|k| r.w.keys[..3].iter().any(|t| t.key_id == k.key_id))
            .map(|k| k.account)
            .collect()
    };
    assert_eq!(key_of(N0 + 5), BTreeSet::from([g1]));
    assert_eq!(key_of(N0 + 6), BTreeSet::from([r.p]));
}

#[test]
fn the_rates_of_an_open_day_are_the_starts() {
    // Rates::open with the issued the start read gives the START's rates:
    // its D and halves, T_p and T_v.
    let r = run();
    let e0 = epoch0(&r);
    for wa in r.walks() {
        for (d, day) in &wa.days {
            let open = archive::Rates::open(&r.w.sched, *d, day.issued_before, r.roster_of(*d), e0.as_ref());
            assert_eq!(open, Some(archive::Rates::of_day(day)), "day {d}");
        }
    }
}

#[test]
fn final_roots_over_the_run_leave_nothing_missing() {
    let r = run();
    let sched = &r.w.sched;
    let day = |s: u64| sched.cycle_day(s).unwrap() as u32;
    // Every block final, as one finalization gives them, with the anchor.
    let mut fin: Vec<(B32, u64, u32)> = vec![(root("anchor"), 0, N0)];
    fin.extend(slots().enumerate().map(|(i, s)| (root_label(s), i as u64 + 1, day(s))));
    let (last, h) = (fin.last().unwrap().0, fin.last().unwrap().1);
    let finals = archive::of_final(last, h, &fin, 0);
    let roots: Vec<&FinalRoots> = finals
        .iter()
        .filter_map(|x| match x {
            Record::Final(_, f) => Some(f),
            _ => None,
        })
        .collect();
    let chain = archive::final_chain(&roots).unwrap();
    assert_eq!(chain.contiguous_to(), Some(h));
    assert!(matches!(finals.last(), Some(Record::Final(_, f)) if f.contiguous_to == h));
    let has_in = |recs: &[Record]| {
        let keys: BTreeSet<(u8, B32, u32)> = recs.iter().map(|x| (x.kind(), x.head().root, x.head().day)).collect();
        move |k: u8, root: &B32, d: u32| keys.contains(&(k, *root, d))
    };
    let has = has_in(&r.records);
    for e in N0..=day(48) {
        let final_roots: Vec<(B32, u64)> = fin.iter().filter(|x| x.2 == e && x.1 > 0).map(|x| (x.0, x.1)).collect();
        assert_eq!(archive::missing(e, &final_roots, &r.slots_of(e), &has), vec![], "day {e}");
    }
    // A VOTES record lost: `missing` names it on its writer's day.
    let i = r.records.iter().position(|x| matches!(x, Record::Votes(h, _) if h.root == root_label(9))).unwrap();
    let mut lost = r.records.clone();
    let gone = lost.remove(i);
    let has = has_in(&lost);
    let e = day(9);
    let final_roots: Vec<(B32, u64)> = fin.iter().filter(|x| x.2 == e && x.1 > 0).map(|x| (x.0, x.1)).collect();
    let own: Vec<(&Head, &Slots)> = r.slots_of(e);
    assert_eq!(archive::missing(e, &final_roots, &own, &has), vec![(gone.kind(), root_label(9), gone.head().day)]);
}

#[test]
fn a_changed_record_fails_its_check() {
    let r = run();
    let walks = r.walks();
    let wa = walks.iter().find(|w| w.days[0].0 == N0 + 1).unwrap();
    let (d, day) = (wa.days[0].0, &wa.days[0].1);
    check_day_of(&r, d, day).unwrap();
    let fails = |m: &Run, x: &DayRecord, what: &str| {
        let e = check_day_of(m, d, x).unwrap_err();
        assert!(e.check == "check_day" && e.what.contains(what), "{what}: {e}");
    };
    // START's blocks for a key one more; a key gone, the paid sums its
    // cut's; T_p, T_v and the paid sums one more.
    let mut more = day.clone();
    let i = more.keys.iter().position(|k| k.blocks > 0).unwrap();
    more.keys[i].blocks += 1;
    fails(&r, &more, "blocks and w");
    let mut less = day.clone();
    less.keys.remove(i);
    (less.paid_issue, less.paid_return) = (0, 0);
    for j in 0..less.keys.len() {
        let x = archive::shares(&less, j).unwrap();
        less.paid_issue += x.proposer_issued + x.voter_issued;
        less.paid_return += x.proposer_returned + x.voter_returned;
    }
    fails(&r, &less, "not in START");
    fails(&r, &DayRecord { slots: day.slots + 1, ..day.clone() }, "T_p");
    fails(&r, &DayRecord { vote_total: day.vote_total + 1, ..day.clone() }, "T_v");
    fails(&r, &DayRecord { paid_issue: day.paid_issue + 1, ..day.clone() }, "paid");
    // A proposer not credited: its block is not the key's.
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let s = m.records.iter_mut().find_map(|x| match x {
        Record::Slots(h, s) if h.day == d && s.proposer.is_some() => Some(s),
        _ => None,
    });
    s.unwrap().proposer.as_mut().unwrap().credited = false;
    fails(&m, day, "blocks and w");
    // A block's SLOTS of the day lost: each slot it holds is right, but
    // the day's slots no longer weigh its T_v.
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let i =
        m.records.iter().position(|x| matches!(x, Record::Slots(h, s) if h.day == d && !s.weights.is_empty())).unwrap();
    m.records.remove(i);
    fails(&m, day, "its slots weigh");
    // The roster's W one more: day N0 + 1 has no whole epoch, so the vote
    // total at its end is what disagrees.
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    for x in m.records.iter_mut() {
        if let Record::Roster(h, c) = x {
            if h.day == d {
                c.w += 1;
            }
        }
    }
    fails(&m, day, "the roster gives");
    // A slot's W_s, and a draw's n.
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let s = m.records.iter_mut().find_map(|x| match x {
        Record::Slots(h, s) if h.day == d && !s.weights.is_empty() => Some(s),
        _ => None,
    });
    s.unwrap().weights[0].1 += 1;
    fails(&m, day, "W_s");
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let s = m.records.iter_mut().find_map(|x| match x {
        Record::Slots(h, s) if h.day == d && !s.draws.is_empty() => Some(s),
        _ => None,
    });
    s.unwrap().draws[0].n -= 1;
    fails(&m, day, "draw over");
    // A whole epoch's W, on the gap's day N0 + 2.
    let (d2, day2) = (wa.days[1].0, &wa.days[1].1);
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let s = m.records.iter_mut().find_map(|x| match x {
        Record::Slots(h, s) if h.day == d2 && !s.whole.is_empty() => Some(s),
        _ => None,
    });
    s.unwrap().whole[0].1 += 1;
    let e = check_day_of(&m, d2, day2).unwrap_err();
    assert!(e.what.contains("whole epoch"), "{e}");
    // An earned vote written as a wide one with its w: still the key's.
    // Not earned, it is lost.
    for earned in [true, false] {
        let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
        let roster = r.roster_of(d).clone();
        let v = m.records.iter_mut().find_map(|x| match x {
            Record::Votes(h, v) if h.day == d && v.groups.iter().any(|g| g.votes.iter().any(|x| x.flags != 0)) => {
                Some(v)
            }
            _ => None,
        });
        let v = v.unwrap();
        let g = v.groups.iter_mut().find(|g| g.votes.iter().any(|x| x.flags != 0)).unwrap();
        let at = g.votes.iter().position(|x| x.flags != 0).unwrap();
        let gv = g.votes.remove(at);
        let w = roster.entries[usize::from(gv.index)].weight;
        let slot = g.slot;
        v.wide.push(archive::Wide { slot, index: gv.index, w, earned: earned && gv.flags & GroupVote::EARNED != 0 });
        let got = check_day_of(&m, d, day);
        assert_eq!(got.is_ok(), earned && gv.flags & GroupVote::EARNED != 0, "{got:?}");
    }
    // A vote's EARNED flag cleared.
    let mut m = Run { records: r.records.clone(), units: r.units.clone(), ..run_shell(&r) };
    let earned = m.records.iter_mut().find_map(|x| match x {
        Record::Votes(h, v) if h.day == d => {
            v.groups.iter_mut().flat_map(|g| g.votes.iter_mut()).find(|v| v.flags & GroupVote::EARNED != 0)
        }
        _ => None,
    });
    earned.unwrap().flags = GroupVote::COUNTED;
    assert!(check_day_of(&m, d, day).is_err());
    // A unit lost, and the unpaid set dropped.
    let refs = day_refs(wa);
    let mut units = r.walk_units(wa);
    let lost = units.iter().position(|u| u.2 != AwardParts::default()).unwrap();
    units.remove(lost);
    assert!(archive::check_walk(&refs, &wa.unpaid, &units).is_err());
    assert!(archive::check_walk(&refs, &BTreeSet::new(), &r.walk_units(wa)).is_err());
    // A later walk's issued_before off by one, and Asset.issued.
    let mut later: Vec<Vec<(u32, DayRecord)>> = walks.iter().map(|w| w.days.clone()).collect();
    later[2][0].1.issued_before += 1;
    let refs: Vec<Vec<(u32, &DayRecord)>> = later.iter().map(|w| w.iter().map(|(d, x)| (*d, x)).collect()).collect();
    let all: Vec<Walk<'_>> = walks.iter().zip(&refs).map(|(w, d)| Walk { days: d, unpaid: &w.unpaid }).collect();
    assert_eq!(archive::check_issued(&all, Some(r.issued_at_anchor), None).unwrap_err().check, "check_issued");
}

/// A Run with the world's state, for a mutated copy of the records.
fn run_shell(r: &Run) -> Run {
    Run {
        w: r.w.clone(),
        records: Vec::new(),
        units: BTreeMap::new(),
        issued_at_anchor: r.issued_at_anchor,
        incident: r.incident,
        p: r.p,
        blocks: BTreeMap::new(),
        by_block: BTreeMap::new(),
    }
}

// ------------------------------------------------- the same bytes (M6)

/// Every record's bytes, in the order written.
fn bytes_of(rs: &[Record]) -> Vec<Vec<u8>> {
    rs.iter().map(archive::encode).collect()
}

#[test]
fn a_rerun_from_genesis_gives_the_same_bytes() {
    let live = run();
    let again = run();
    assert_eq!(bytes_of(&again.records), bytes_of(&live.records));
    assert_eq!(again.w.s.roots(), live.w.s.roots());
}

#[test]
fn a_gap_advanced_a_day_at_a_time_gives_the_bytes_of_one_run() {
    let once = run_with(Advance::Once);
    let by_days = run_with(Advance::ByDays);
    // The two ways run the same chain: the trees after every block are
    // the same at the end, and so is every record, byte for byte.
    assert_eq!(by_days.w.s.roots(), once.w.s.roots());
    assert_eq!(bytes_of(&by_days.records), bytes_of(&once.records));
    // And they took different ways there. Block 36's run to slot 36 at
    // once adds epochs 15 to 17 whole (slots 30 to 35); a day at a time,
    // day N0 + 7's run ends at its slot 31, so its last epoch, 15, is
    // drawn slot by slot, as is N0 + 8's last, 17, which ends where the
    // block's own epoch starts. of_block's one-shot form makes them whole
    // again.
    let (a, b) = (&once.blocks[&36], &by_days.blocks[&36]);
    let slots = |x: &BlockOut| x.weights.iter().map(|w| w.0).collect::<Vec<_>>();
    let epochs = |x: &BlockOut| x.whole.iter().map(|w| w.0).collect::<Vec<_>>();
    assert_eq!((slots(a), epochs(a)), (vec![29, 36], vec![15, 16, 17]));
    assert_eq!((slots(b), epochs(b)), (vec![29, 30, 31, 34, 35, 36], vec![16]));
    let drawn = |x: &BlockOut| x.draws.iter().map(|d| d.epoch).collect::<Vec<_>>();
    assert_eq!((drawn(a), drawn(b)), (vec![14, 18], vec![14, 15, 17, 18]));
    assert!(!b.fixes.is_empty(), "the gap's fixes");
    // Block 14's gap too: day N0 + 2's last epoch, 5.
    assert_eq!(epochs(&once.blocks[&14]), [5, 6]);
    assert_eq!(epochs(&by_days.blocks[&14]), [6]);
}

/// A record's key in the logs: (kind, root, day).
fn key(r: &Record) -> (u8, B32, u32) {
    (r.kind(), r.head().root, r.head().day)
}

#[test]
fn a_replay_past_the_final_block_gives_the_live_and_reconcile_bytes() {
    // BACKFILL-DESIGN's check 5, in its shape. Open wrote day N0's ROSTER
    // from the genesis files. The live writer recorded every block as it
    // ran but lost blocks 16, 17 and 40's records (crashes before their
    // sync). Finality stands at block 24: the reconcile at open records the
    // blocks above it again from their `Applied` (here, the same facts), so
    // block 40's come back. The backfill's replay from genesis, a node
    // catching up a day at a time, runs past F to the head. For every key
    // the logs hold, its bytes are the logs'; it writes the keys they lack,
    // blocks 16 and 17's; and the logs are then the live run's, whole.
    //
    // It covers the block records, SLOTS, VOTES, ROSTER and START, which
    // of_block writes. FINAL's union by height and CHECKED's rule of the
    // highest seq are the node's records, held by M5's unit tests
    // (`final_chain`, `in_force` in tests/archive.rs). The live frame's
    // path, slot processing run ahead and cached, against chain-block's
    // received path is the node lane's devnet test (BACKFILL-DESIGN
    // section 4).
    let live = run();
    let f_slot = 24;
    let lost = [16, 17, 40];
    let mut logs: BTreeMap<(u8, B32, u32), Vec<u8>> = BTreeMap::new();
    logs.insert(key(&live.records[0]), archive::encode(&live.records[0]));
    for (s, rs) in &live.by_block {
        if !lost.contains(s) {
            logs.extend(rs.iter().map(|r| (key(r), archive::encode(r))));
        }
    }
    // The reconcile: every block above F, from its Applied.
    for (s, b) in live.blocks.range(f_slot + 1..) {
        for r in kept(b, &live.w) {
            let k = key(&r);
            let bytes = archive::encode(&r);
            if let Some(held) = logs.get(&k) {
                assert_eq!(held, &bytes, "the reconcile, block {s}: {k:?}");
            }
            logs.entry(k).or_insert(bytes);
        }
    }
    let replay = run_with(Advance::ByDays);
    let (mut compared, mut written) = (0, 0);
    for r in &replay.records {
        let bytes = archive::encode(r);
        match logs.get(&key(r)) {
            Some(held) => {
                assert_eq!(held, &bytes, "check 5: {:?}", key(r));
                compared += 1;
            }
            None => {
                logs.insert(key(r), bytes);
                written += 1;
            }
        }
    }
    let whole: BTreeMap<(u8, B32, u32), Vec<u8>> = live.records.iter().map(|r| (key(r), archive::encode(r))).collect();
    assert_eq!(whole.len(), live.records.len(), "one record a key");
    assert_eq!(logs, whole, "the logs after the backfill are the live run's");
    // The backfill wrote blocks 16 and 17's records, below F, which only
    // it could; every other key it compared.
    let lost_keys: usize = [16, 17].iter().map(|s| live.by_block[s].len()).sum();
    assert!(lost_keys > 0);
    assert_eq!((written, compared), (lost_keys, whole.len() - lost_keys));
}
