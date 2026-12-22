//! The network awards reads of the index: each settle row's first day and
//! the upgrade from version 1 records, the rows by day, the blocks a day
//! counts, and the day logs (days.rs): a turn's compact form, its votes
//! read back, the final marks, a torn tail and damage, and a rebuild that
//! keeps them.

use std::collections::{BTreeMap, BTreeSet};

use chain_block::testing::sched;
use chain_exec::consensus::votes::First;
use chain_exec::consensus::RosterEntry;

use super::codec::{self, Record};
use super::days::{self, DayRecord, DaySource, Loose, RosterAt, RosterCopy, Turn, TurnRows};
use super::disk;
use super::*;

fn b32(n: u8) -> B32 {
    [n; 32]
}

fn row(account: u8, key: u8, first: Option<u32>, cycle: u32, award: u128) -> Settled {
    Settled {
        account: b32(account),
        key_id: b32(key),
        cycle,
        first,
        award,
        proposer_issued: award / 2,
        voter_issued: award - award / 2,
        proposer_returned: 0,
        voter_returned: 0,
        released: 1,
        fees: 0,
        forfeited: 0,
        charged: 0,
        unvested: award,
        claimable_paid: 0,
    }
}

fn block(root: u8, parent: u8, height: u64, day: u32) -> IndexBlock {
    IndexBlock {
        root: b32(root),
        parent: b32(parent),
        slot: height,
        height,
        day,
        time_ms: 0,
        proposer_key: b32(0x90),
        proposer_account: b32(0x91),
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

/// A block's place for a turn: parent and all.
fn info(root: B32, height: u64, slot: u64, day: u32) -> crate::store::BlockInfo {
    crate::store::BlockInfo { root, parent: [0; 32], slot, height, day }
}

fn tempdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("chain-node-days-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

// ------------------------------------------------- the first day

/// The node lane's trap: an index rc.17 wrote, with no first days, opens
/// as it is. Its settle rows stay, the first day unknown, with no rebuild
/// (a rebuild can't execute, so it would lose them); the next block's rows
/// keep theirs in `firsts.log`, and both read after a restart.
#[test]
fn an_index_written_before_the_first_days_opens_and_keeps_its_settle_rows() {
    let dir = tempdir("v1");
    std::fs::create_dir_all(&dir).unwrap();
    let mut old = block(1, 0, 1, 20770);
    old.settled = vec![row(0xa1, 0x61, None, 20770, 100), row(0xa2, 0x62, None, 20770, 50)];
    std::fs::write(dir.join(disk::BLOCKS), disk::frame(&codec::encode(&Record::Block(Box::new(old))))).unwrap();
    let fin = Record::Final { finalized: vec![b32(1)], pruned: vec![], at_ms: 5 };
    std::fs::write(dir.join(disk::FINAL), disk::frame(&codec::encode(&fin))).unwrap();
    {
        let (mut ix, opened) = Index::open(&dir).expect("rc.17's logs open, no rebuild");
        assert!(opened.cut.is_empty() && !opened.created);
        let rows = ix.settled_of(&b32(0xa1), &BTreeSet::new());
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].1.first, rows[0].1.cycle, rows[0].1.award), (None, 20770, 100), "first day unknown");
        assert_eq!(ix.settled_on(20770, &BTreeSet::new()).len(), 2, "by day too");
        let mut new = block(2, 1, 2, 20771);
        new.settled = vec![row(0xa1, 0x61, Some(20769), 20771, 70)];
        ix.kept(new).unwrap();
    }
    let (ix, _) = Index::open(&dir).expect("both read");
    let chain: BTreeSet<B32> = [b32(2)].into();
    let rows = ix.settled_of(&b32(0xa1), &chain);
    assert_eq!(rows.iter().map(|(_, s)| (s.first, s.cycle)).collect::<Vec<_>>(), [(None, 20770), (Some(20769), 20771)]);
    assert_eq!(ix.lumped_over(20770, &chain).len(), 1, "the lump reads again after the restart");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The block's record stays as rc.17 reads it, version 1 with no first
/// day; the first days are their own record. A list that doesn't match
/// its block's rows is passed over (the rows' first days unknown), and an
/// index without `firsts.log` (rc.17 ran on it again) opens the same way.
#[test]
fn the_first_days_go_in_their_own_log_and_the_block_record_stays_rc17s() {
    let mut b = block(1, 0, 1, 20772);
    b.settled = vec![row(0xa1, 0x61, Some(20770), 20772, 9), row(0xa1, 0, Some(20772), 20772, 0)];
    let bytes = codec::encode(&Record::Block(Box::new(b.clone())));
    assert_eq!(bytes[1], 1, "version 1, as rc.17 wrote it");
    let Record::Block(back) = codec::decode(&bytes).unwrap() else { panic!("a block") };
    assert!(back.settled.iter().all(|s| s.first.is_none()), "the record carries no first day");
    let f = Record::Firsts { root: b32(1), firsts: vec![20770, 20772] };
    assert_eq!(codec::decode(&codec::encode(&f)).unwrap(), f);

    let dir = tempdir("firsts");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(b.clone()).unwrap();
        let mut two = block(2, 1, 2, 20772);
        two.settled = vec![row(0xa2, 0x62, Some(20771), 20772, 4)];
        ix.kept(two).unwrap();
    }
    let chain: BTreeSet<B32> = [b32(1), b32(2)].into();
    let firsts = |ix: &Index| {
        let mut v: Vec<_> = ix.settled_on(20772, &chain).iter().map(|(_, s)| s.first).collect();
        v.sort_unstable();
        v
    };
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(firsts(&ix), [Some(20770), Some(20771), Some(20772)]);
    drop(ix);
    // A list of the wrong length for block 1, ahead of its own.
    let path = dir.join(disk::FIRSTS);
    let mut log = disk::frame(&codec::encode(&Record::Firsts { root: b32(1), firsts: vec![1] }));
    log.extend(std::fs::read(&path).unwrap());
    std::fs::write(&path, &log).unwrap();
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(firsts(&ix), [None, None, Some(20771)], "block 1's rows: unknown, never another's days");
    drop(ix);
    // Damage mid-log: the log is set aside, never the open failed (which
    // would rebuild and lose the rows); the days before it stay.
    let mut log = std::fs::read(&path).unwrap();
    let good = disk::frame(&codec::encode(&Record::Firsts { root: b32(2), firsts: vec![20771] }));
    let at = log.len();
    log.extend_from_slice(&good);
    log.extend_from_slice(&good);
    log[at + 6] ^= 0xff;
    std::fs::write(&path, &log).unwrap();
    let (ix, opened) = Index::open(&dir).expect("damage in firsts.log never fails the open");
    assert!(opened.firsts_rewritten && dir.join("firsts.log.damaged").exists());
    assert_eq!(firsts(&ix), [None, None, Some(20771)], "every record that reads stays");
    assert_eq!(ix.len(), 2, "every block and its rows");
    drop(ix);
    let (ix, opened) = Index::open(&dir).expect("the rewritten log");
    assert!(!opened.firsts_rewritten && opened.cut.is_empty(), "written again whole: {opened:?}");
    assert_eq!(firsts(&ix), [None, None, Some(20771)], "and still there a restart later");
    drop(ix);
    // A later release's record, of a kind or a version this one doesn't
    // read, is skipped, never damage; a torn tail is cut.
    let mut log = std::fs::read(&path).unwrap();
    let mut later = codec::encode(&Record::Firsts { root: b32(9), firsts: vec![1] });
    later[1] = 2;
    log.extend_from_slice(&disk::frame(&later));
    let torn = disk::frame(&codec::encode(&Record::Firsts { root: b32(8), firsts: vec![1] }));
    log.extend_from_slice(&torn[..torn.len() - 1]);
    std::fs::write(&path, &log).unwrap();
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.firsts_rewritten);
    assert_eq!(opened.cut, vec![(disk::FIRSTS, (torn.len() - 1) as u64)]);
    assert_eq!(firsts(&ix), [None, None, Some(20771)]);
    drop(ix);
    std::fs::remove_file(&path).unwrap();
    let (ix, opened) = Index::open(&dir).expect("no firsts.log: rc.17 ran here again");
    assert!(opened.cut.is_empty() && !opened.firsts_rewritten);
    assert_eq!(firsts(&ix), [None, None, None]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 7.5's walk after a gap: one unit pays days 10 to 12. It reads on day
/// 12 as settled there, on days 10 and 11 as lumped into it, and leaves
/// every by-day map when its block is pruned.
#[test]
fn a_lumped_row_reads_on_its_last_day_and_over_its_earlier_ones() {
    let mut ix = Index::in_memory();
    let mut b = block(1, 0, 1, 13);
    b.settled = vec![row(0xa1, 0x61, Some(10), 12, 30), row(0xa2, 0x62, Some(12), 12, 5)];
    ix.kept(b).unwrap();
    let chain: BTreeSet<B32> = [b32(1)].into();
    let on = |ix: &Index, d| ix.settled_on(d, &chain).iter().map(|(_, s)| s.key_id[0]).collect::<Vec<_>>();
    let over = |ix: &Index, d| ix.lumped_over(d, &chain).iter().map(|(_, s)| s.key_id[0]).collect::<Vec<_>>();
    assert_eq!(on(&ix, 12), [0x61, 0x62]);
    assert!(on(&ix, 10).is_empty() && on(&ix, 11).is_empty());
    assert_eq!((over(&ix, 10), over(&ix, 11)), (vec![0x61], vec![0x61]));
    assert!(over(&ix, 12).is_empty() && over(&ix, 9).is_empty());
    assert!(ix.settled_on(12, &BTreeSet::new()).is_empty(), "off the reader's chain");
    ix.finalized(&[], &[b32(1)]).unwrap();
    assert!(over(&ix, 10).is_empty() && on(&ix, 12).is_empty());
    assert_eq!(ix.map_entries(), 0);
}

/// A day's blocks: final ones up to the read's finalized height, and the
/// held ones the read's head descends from; where the index starts.
#[test]
fn a_day_counts_its_final_blocks_and_the_held_ones_on_the_chain() {
    let mut ix = Index::in_memory();
    for h in 1..=5u8 {
        let day = if h <= 3 { 20770 } else { 20771 };
        ix.kept(block(h, h - 1, u64::from(h), day)).unwrap();
    }
    ix.kept(block(9, 4, 5, 20771)).unwrap();
    ix.finalized(&[b32(1), b32(2), b32(3), b32(4)], &[]).unwrap();
    assert_eq!(ix.counted_from_day(), None, "from the anchor's child");
    struct Read(BTreeSet<B32>, u64);
    impl OnChain for Read {
        fn above_final(&self, r: &B32) -> bool {
            self.0.contains(r)
        }
        fn final_height(&self) -> u64 {
            self.1
        }
    }
    let head5 = Read([b32(5)].into(), 4);
    assert_eq!((ix.blocks_on(20770, &head5), ix.blocks_on(20771, &head5)), (3, 2));
    let older = Read([b32(3), b32(4), b32(5)].into(), 2);
    assert_eq!(ix.blocks_on(20770, &older), 3, "a block final since the read counts once");
    assert_eq!(ix.blocks_on(20771, &older), 2);
    assert_eq!(ix.blocks_on(20771, &Read(BTreeSet::new(), 4)), 1, "the fork's block is off the chain");
    let mut late = Index::in_memory();
    late.kept(block(7, 6, 7, 20772)).unwrap();
    assert_eq!(late.counted_from_day(), Some(20773), "an index begun mid-chain counts from the next whole day");
}

// ------------------------------------------------- the day logs

/// A roster of `n` keys, ascending by keyId, each key's code its last
/// pubkey bytes.
fn roster(n: u8, account_of: impl Fn(u8) -> u8) -> Vec<RosterEntry> {
    (1..=n)
        .map(|i| {
            let mut pubkey = [0u8; 48];
            pubkey[44..].copy_from_slice(&[i, i, 0xc0, 0xde]);
            RosterEntry {
                key_id: b32(0x10 + i),
                pubkey,
                account: b32(account_of(i)),
                weight: 100 + u64::from(i),
                first: false,
                active: true,
            }
        })
        .collect()
}

/// Key `0x10 + i`'s entry as its block's proposer.
fn proposer(key: u8) -> RosterEntry {
    let i = key - 0x10;
    let mut pubkey = [0u8; 48];
    pubkey[44..].copy_from_slice(&[i, i, 0xc0, 0xde]);
    RosterEntry { key_id: b32(key), pubkey, account: b32(0xa1), weight: 100, first: false, active: true }
}

struct Rosters(BTreeMap<u32, (B32, Vec<RosterEntry>)>);

impl RosterAt for Rosters {
    fn at(&self, day: u32) -> Option<(B32, &[RosterEntry])> {
        self.0.get(&day).map(|(r, l)| (*r, l.as_slice()))
    }
}

/// A first-included vote; `index` and `weight` are the awards archive's
/// (core's M3), which this index doesn't read.
fn vote(slot: u64, key: u8, account: u8, w: u64) -> First {
    First { slot, key_id: b32(key), account: b32(account), w, index: 0, weight: w }
}

/// The test chain's day of a slot.
fn day_of(slot: u64) -> u32 {
    u32::try_from(sched(vec![]).cycle_day(slot).unwrap()).unwrap()
}

/// A turn holds one bitmap per slot over that slot's day's roster, odd
/// weights beside it and unplaceable votes whole; read back on the roster
/// copies, it gives every vote as execution listed it, codes included.
#[test]
fn a_turns_votes_read_back_from_its_bitmaps_and_roster_copies() {
    let s = sched(vec![]);
    // Slot 4 starts the test chain's second day (api_ports.rs).
    let (d0, d1) = (day_of(3), day_of(4));
    assert_eq!(d1, d0 + 1);
    let r0 = roster(10, |i| 0xa0 + i % 3);
    let r1 = roster(12, |i| 0xa0 + i % 3);
    let rosters = Rosters([(d0, (b32(0x70), r0.clone())), (d1, (b32(0x71), r1.clone()))].into());
    let first = vec![
        vote(3, 0x11, 0xa1, 101),
        vote(3, 0x1a, 0xa1, 110),
        vote(3, 0x13, 0xa0, 0), // another target: w 0
        vote(4, 0x1c, 0xa0, 112),
        vote(4, 0x12, 0xa2, 7),   // a w that is neither: kept beside
        vote(4, 0x55, 0xa9, 50),  // no such key: loose
        vote(4, 0x14, 0xa9, 104), // the wrong account: loose
    ];
    let rows = TurnRows::of(&info(b32(0xee), 9, 5, d1), &proposer(0x13), &first, &s, &rosters);
    let t = &rows.turn;
    assert_eq!(t.rosters, vec![(d0, b32(0x70)), (d1, b32(0x71))], "in the order the votes name them");
    assert_eq!((t.proposer, t.proposer_account, t.proposer_code), (b32(0x13), b32(0xa1), [3, 3, 0xc0, 0xde]));
    assert_eq!(t.groups.len(), 2);
    assert_eq!((t.groups[0].slot, t.groups[0].len, t.groups[0].bits.len()), (3, 10, 2));
    assert_eq!(t.groups[0].odd, vec![(2, 0)]);
    assert_eq!(t.groups[1].odd, vec![(1, 7)]);
    assert_eq!(t.loose.len(), 2);
    assert_eq!(t.loose[0], Loose { slot: 4, key_id: b32(0x55), account: b32(0xa9), w: 50 });
    assert_eq!(rows.copies.len(), 2);
    let copies: BTreeMap<(u32, B32), RosterCopy> = rows.copies.iter().map(|c| ((c.day, c.root), c.clone())).collect();
    let (votes, unplaced) = t.votes(&copies);
    assert_eq!(unplaced, 0);
    let got: Vec<(u64, u8, u8, u64)> = votes.iter().map(|v| (v.slot, v.key_id[0], v.account[0], v.w)).collect();
    assert_eq!(
        got,
        vec![
            (3, 0x11, 0xa1, 101),
            (3, 0x13, 0xa0, 0),
            (3, 0x1a, 0xa1, 110),
            (4, 0x12, 0xa2, 7),
            (4, 0x1c, 0xa0, 112),
            (4, 0x55, 0xa9, 50),
            (4, 0x14, 0xa9, 104),
        ],
        "every vote, by slot then roster place, the loose ones last"
    );
    assert_eq!(votes[0].code, Some([1, 1, 0xc0, 0xde]));
    assert_eq!(votes[5].code, None, "a loose vote has no code");
    let one_less: BTreeMap<_, _> = copies.into_iter().filter(|((d, _), _)| *d == d1).collect();
    assert_eq!(t.votes(&one_less).1, 1, "a group whose roster copy is missing is counted, not guessed");
    // With no roster held at all, every vote is kept whole.
    let none = TurnRows::of(&info(b32(0xee), 9, 5, d1), &proposer(0x13), &first, &s, &Rosters(BTreeMap::new()));
    assert!(none.turn.groups.is_empty() && none.turn.loose.len() == first.len() && none.copies.is_empty());
}

/// Every record reads back as written; the decoder refuses a bit past the
/// roster, odd votes out of order and a roster copy out of order, and
/// skips a kind or version it doesn't know.
#[test]
fn each_day_record_reads_back_and_bad_ones_are_refused() {
    let s = sched(vec![]);
    let rosters = Rosters([(day_of(3), (b32(0x70), roster(10, |_| 0xa1)))].into());
    let rows = TurnRows::of(
        &info(b32(0xee), 9, 4, day_of(4)),
        &proposer(0x11),
        &[vote(3, 0x12, 0xa1, 102), vote(3, 0x13, 0xa1, 0)],
        &s,
        &rosters,
    );
    for r in [
        DayRecord::Turn(Box::new(rows.turn.clone())),
        DayRecord::Roster(rows.copies[0].clone()),
        DayRecord::Final(vec![b32(1), b32(2)]),
    ] {
        assert_eq!(days::decode(&days::encode(&r)).unwrap(), Some(r));
    }
    let mut past = rows.turn.clone();
    past.groups[0].bits[1] |= 0x80; // bit 15 of a 10-entry roster
    assert!(days::decode(&days::encode(&DayRecord::Turn(Box::new(past)))).is_err());
    let mut odd = rows.turn.clone();
    odd.groups[0].odd = vec![(3, 0), (2, 0)];
    assert!(days::decode(&days::encode(&DayRecord::Turn(Box::new(odd)))).is_err());
    let mut copy = rows.copies[0].clone();
    copy.lines.swap(0, 1);
    assert!(days::decode(&days::encode(&DayRecord::Roster(copy))).is_err());
    let mut later = days::encode(&DayRecord::Final(vec![b32(1)]));
    later[1] = 2;
    assert_eq!(days::decode(&later).unwrap(), None, "a later version is skipped");
    later[0] = 9;
    assert_eq!(days::decode(&later).unwrap(), None, "so is a later kind");
}

/// The index writes each kept block's turn into its day's log with the
/// roster copies once a run, and a finalization's marks into each day's
/// log; a reader gets every turn once, the copies and the marks.
#[test]
fn kept_turns_and_final_marks_reach_each_days_log() {
    let s = sched(vec![]);
    let (d0, d1) = (day_of(3), day_of(4));
    let rosters = Rosters([(d0, (b32(0x70), roster(4, |_| 0xa1))), (d1, (b32(0x71), roster(4, |_| 0xa1)))].into());
    let mut ix = Index::in_memory_with_days();
    for (root, slot) in [(1u8, 3u64), (2, 4), (3, 5)] {
        let day = day_of(slot);
        let first = vec![vote(slot - 1, 0x11, 0xa1, 101)];
        let rows = TurnRows::of(&info(b32(root), slot, slot, day), &proposer(0x12), &first, &s, &rosters);
        let mut b = block(root, root - 1, slot, day);
        b.slot = slot;
        ix.kept_turn(b.clone(), Some(&rows)).unwrap();
        ix.kept_turn(b, Some(&rows)).unwrap(); // a repeat writes nothing
    }
    ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    let l0 = ix.day_log(d0).load().unwrap();
    let l1 = ix.day_log(d1).load().unwrap();
    assert_eq!(l0.turns.iter().map(|t| t.root[0]).collect::<Vec<_>>(), [1]);
    assert_eq!(l1.turns.iter().map(|t| t.root[0]).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(l0.rosters.keys().copied().collect::<Vec<_>>(), [(d0, b32(0x70))], "each copy once, in its day's log");
    assert_eq!(l1.rosters.keys().copied().collect::<Vec<_>>(), [(d1, b32(0x71))]);
    assert_eq!((l0.finals.len(), l1.finals.len()), (1, 1));
    assert!(l1.finals.contains(&b32(2)) && !l1.finals.contains(&b32(3)));
    assert_eq!(ix.day_logs(), [d0, d1].into());
    assert!(!l0.damaged && !l1.damaged);
    assert_eq!(Index::in_memory().day_log(d0), DaySource::None, "an in-memory index keeps none");
}

/// On disk: a torn last frame is cut before the run's first append, so
/// the next record reads; a damaged frame with good ones after it is
/// passed over by its mark and flagged; a reopened index appends on, and
/// a rebuild carries the logs into its new folder.
#[test]
fn the_day_logs_survive_a_tear_damage_a_restart_and_a_rebuild() {
    let s = sched(vec![]);
    let d1 = day_of(4);
    let rosters = Rosters([(d1, (b32(0x71), roster(4, |_| 0xa1)))].into());
    let dir = tempdir("disk");
    let turn = |root: u8, slot: u64| {
        let first = vec![vote(slot, 0x11, 0xa1, 101)];
        TurnRows::of(&info(b32(root), slot, slot, d1), &proposer(0x12), &first, &s, &rosters)
    };
    let b = |root: u8, slot: u64| {
        let mut b = block(root, root - 1, slot, d1);
        b.slot = slot;
        b
    };
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept_turn(b(1, 4), Some(&turn(1, 4))).unwrap();
    }
    let path = dir.join(days::DIR).join(format!("{d1}.log"));
    let whole = std::fs::read(&path).unwrap();
    let torn = days::frame(&days::encode(&DayRecord::Final(vec![b32(1)])));
    let mut bytes = whole.clone();
    bytes.extend_from_slice(&torn[..torn.len() - 2]);
    std::fs::write(&path, &bytes).unwrap();
    assert_eq!(days::read_log(&bytes).turns.len(), 1, "a torn tail is the log's end to a reader");
    assert!(!days::read_log(&bytes).damaged);
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept_turn(b(2, 5), Some(&turn(2, 5))).unwrap();
        ix.finalized(&[b32(1)], &[]).unwrap();
    }
    let log = ix_log(&dir, d1);
    assert_eq!(log.turns.iter().map(|t| t.root[0]).collect::<Vec<_>>(), [1, 2], "the tear was cut first");
    assert!(log.finals.contains(&b32(1)) && !log.damaged);
    // Damage in the middle: a reader passes over it to the next mark.
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = whole.len() + 10;
    bytes[mid] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let log = ix_log(&dir, d1);
    assert!(log.damaged);
    assert!(log.turns.iter().any(|t| t.root[0] == 1), "the records before it read");
    assert!(log.finals.contains(&b32(1)), "and those after it");
    // A rebuild sets the old folder aside but carries the day logs over.
    let (st, _, sc) = super::tests::store_of(2, 2, None);
    let (ix, _) = rebuild::rebuild(&st, &sc, Some(&dir), None, 7).unwrap();
    assert!(path.exists(), "the day logs moved into the new folder");
    assert!(ix.day_log(d1).load().unwrap().turns.iter().any(|t| t.root[0] == 1));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(dir.with_file_name("index.damaged-7"));
}

fn ix_log(dir: &std::path::Path, day: u32) -> days::DayLog {
    DaySource::File(dir.join(days::DIR).join(format!("{day}.log"))).load().unwrap()
}

/// A turn of a block whose day's roster no copy holds still reads: its
/// placed votes are counted as unplaced, its loose ones read whole.
#[test]
fn a_turn_without_its_roster_copy_reads_its_loose_votes() {
    let t = Turn {
        root: b32(1),
        height: 1,
        slot: 1,
        proposer: b32(2),
        proposer_account: b32(0xa2),
        proposer_code: [2; 4],
        rank: 0,
        rosters: vec![(1, b32(3))],
        groups: vec![days::Group { slot: 1, roster: 0, len: 4, bits: vec![0b0101], odd: vec![] }],
        loose: vec![Loose { slot: 1, key_id: b32(4), account: b32(5), w: 6 }],
    };
    let (votes, unplaced) = t.votes(&BTreeMap::new());
    assert_eq!((votes.len(), unplaced), (1, 1));
}

/// A rebuild finalizes the whole stored chain, but writes no day log for
/// a day without one: marks go only where a turn is.
#[test]
fn a_rebuild_writes_no_day_log_for_days_without_turns() {
    let (st, _, sc) = super::tests::store_of(3, 3, None);
    let dir = tempdir("rebuild-none");
    let (ix, done) = rebuild::rebuild(&st, &sc, Some(&dir), None, 1).unwrap();
    assert_eq!(done.blocks, 3);
    assert!(ix.day_logs().is_empty() && ix.turns_from().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed write is counted and the next one tries again, the log
/// reopened, its roster copy written then: one bad moment never stops the
/// logs for the run. Turns over more days than the logs held open read
/// back whole, each reopened log cut at no good record.
#[test]
fn a_failed_day_log_write_is_retried_and_many_days_read_back() {
    let s = sched(vec![]);
    let dir = tempdir("retry");
    let (mut ix, _) = Index::open(&dir).unwrap();
    let days: Vec<u32> = (0..6u32).map(|i| day_of(4) + i).collect();
    let rosters = Rosters(days.iter().map(|d| (*d, (b32(0x70 + (*d % 8) as u8), roster(4, |_| 0xa1)))).collect());
    // A slot an hour into each day, by the test chain's clock.
    let slot_in = |day: u32| s.slot_at_ms(u64::from(day) * 86_400_000 + 3_600_000).unwrap();
    let turn = |root: u8, day: u32| {
        let slot = slot_in(day);
        TurnRows::of(
            &info(b32(root), u64::from(root), slot, day),
            &proposer(0x12),
            &[vote(slot, 0x11, 0xa1, 101)],
            &s,
            &rosters,
        )
    };
    let blk = |root: u8, day: u32| {
        let mut b = block(root, root - 1, u64::from(root), day);
        b.slot = slot_in(day);
        b
    };
    // The first day's log can't be made: a folder stands in its place.
    let blocked = dir.join(days::DIR).join(format!("{}.log", days[0]));
    std::fs::create_dir_all(&blocked).unwrap();
    ix.kept_turn(blk(1, days[0]), Some(&turn(1, days[0]))).unwrap();
    assert_eq!((ix.day_log_failures(), ix.turns_from()), (1, None), "counted; nothing claimed");
    assert!(!ix.is_poisoned(), "the index itself is fine");
    std::fs::remove_dir(&blocked).unwrap();
    for (i, d) in days.iter().enumerate() {
        let root = u8::try_from(i).unwrap() + 2;
        ix.kept_turn(blk(root, *d), Some(&turn(root, *d))).unwrap();
    }
    assert_eq!(ix.turns_from(), Some((days[0], 2)));
    for (i, d) in days.iter().enumerate() {
        let log = ix.day_log(*d).load().unwrap();
        assert_eq!(log.turns.iter().map(|t| t.root[0]).collect::<Vec<_>>(), [u8::try_from(i).unwrap() + 2], "day {d}");
        assert_eq!(log.rosters.len(), 1, "day {d}: its roster copy, written once the write worked");
        assert!(!log.damaged);
    }
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A vote execution lists twice is kept once, so the record still reads.
#[test]
fn a_vote_listed_twice_is_kept_once() {
    let s = sched(vec![]);
    let rosters = Rosters([(day_of(3), (b32(0x70), roster(4, |_| 0xa1)))].into());
    let twice = [vote(3, 0x12, 0xa1, 0), vote(3, 0x12, 0xa1, 0), vote(3, 0x11, 0xa1, 101), vote(3, 0x11, 0xa1, 101)];
    let rows = TurnRows::of(&info(b32(1), 1, 4, day_of(4)), &proposer(0x11), &twice, &s, &rosters);
    let rec = DayRecord::Turn(Box::new(rows.turn.clone()));
    assert_eq!(days::decode(&days::encode(&rec)).unwrap(), Some(rec));
    let copies = rows.copies.iter().map(|c| ((c.day, c.root), c.clone())).collect();
    assert_eq!(rows.turn.votes(&copies).0.len(), 2);
}

/// Past a damaged record the reader looks for the next one by its length,
/// kind and version before its checksum, so a large damaged record costs
/// a scan, not a hash at every byte; the records after it read.
#[test]
fn a_large_damaged_first_days_record_is_passed_over_cheaply() {
    let dir = tempdir("firsts-big");
    std::fs::create_dir_all(&dir).unwrap();
    let rec =
        |root: u8, n: usize| disk::frame(&codec::encode(&Record::Firsts { root: b32(root), firsts: vec![20_770; n] }));
    let mut log = rec(1, 2);
    let big_at = log.len();
    log.extend(rec(2, 300_000));
    log.extend(rec(3, 1));
    log[big_at + 100] ^= 0xff;
    std::fs::write(dir.join(disk::FIRSTS), &log).unwrap();
    let started = std::time::Instant::now();
    let read = disk::read_firsts(&dir.join(disk::FIRSTS)).unwrap();
    assert!(read.damaged && read.cut == 0);
    assert_eq!(read.by_root.keys().map(|k| k[0]).collect::<Vec<_>>(), [1, 3]);
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A final mark a failed write didn't record goes with the next
/// finalization's, so a day's blocks don't stay part recorded for good.
#[test]
fn a_final_mark_that_failed_is_written_with_the_next() {
    let s = sched(vec![]);
    let (d1, d2) = (day_of(4), day_of(4) + 1);
    let rosters = Rosters([(d1, (b32(0x71), roster(4, |_| 0xa1))), (d2, (b32(0x72), roster(4, |_| 0xa1)))].into());
    let slot_in = |day: u32| s.slot_at_ms(u64::from(day) * 86_400_000 + 3_600_000).unwrap();
    let kept = |ix: &mut Index, root: u8, day: u32| {
        let slot = slot_in(day);
        let rows = TurnRows::of(&info(b32(root), u64::from(root), slot, day), &proposer(0x12), &[], &s, &rosters);
        let mut b = block(root, root - 1, u64::from(root), day);
        b.slot = slot;
        ix.kept_turn(b, Some(&rows)).unwrap();
    };
    let dir = tempdir("unmarked");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        kept(&mut ix, 1, d1);
    }
    let path = dir.join(days::DIR).join(format!("{d1}.log"));
    let set_ro = |ro: bool| {
        let mut p = std::fs::metadata(&path).unwrap().permissions();
        p.set_readonly(ro);
        std::fs::set_permissions(&path, p).unwrap();
    };
    set_ro(true);
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.finalized(&[b32(1)], &[]).unwrap();
    assert_eq!(ix.day_log_failures(), 1, "the mark's write failed");
    assert!(!ix.day_log(d1).load().unwrap().finals.contains(&b32(1)));
    set_ro(false);
    kept(&mut ix, 2, d2);
    ix.finalized(&[b32(2)], &[]).unwrap();
    assert!(ix.day_log(d1).load().unwrap().finals.contains(&b32(1)), "written with the next finalization's");
    assert!(ix.day_log(d2).load().unwrap().finals.contains(&b32(2)));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A backup's block's turn (P61 8.2) carries its rank in a turn of version
/// 3; a proposer's keeps version 2's bytes, so a day log of rule version 3
/// reads as before, and a release that knows only version 2 skips a ranked
/// turn.
#[test]
fn a_backup_blocks_turn_says_its_rank() {
    let t = Turn {
        root: b32(1),
        height: 1,
        slot: 1,
        proposer: b32(2),
        proposer_account: b32(0xa2),
        proposer_code: [2; 4],
        rank: 0,
        rosters: vec![],
        groups: vec![],
        loose: vec![],
    };
    let plain = days::encode(&DayRecord::Turn(Box::new(t.clone())));
    assert_eq!(plain[1], days::VERSION_TURN);
    let ranked = Turn { rank: 1, ..t.clone() };
    let bytes = days::encode(&DayRecord::Turn(Box::new(ranked.clone())));
    assert_eq!((bytes[1], bytes.len()), (days::VERSION_TURN_RANKED, plain.len() + 1));
    assert_eq!(days::decode(&bytes).unwrap(), Some(DayRecord::Turn(Box::new(ranked))));
    assert_eq!(days::decode(&plain).unwrap(), Some(DayRecord::Turn(Box::new(t))));
}
