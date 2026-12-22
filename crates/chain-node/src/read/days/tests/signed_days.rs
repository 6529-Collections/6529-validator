//! Each key's days signed and missed (`key_days`): the chain's award marks
//! over the day's list once the next day has applied, final days only;
//! days whose marks are going, or that the award rule doesn't cover, never
//! held; a day closed on a branch the chain left copied again; the newest
//! 64 kept across a restart, each day read back given only once its
//! closing block is found on the chain; and the file's bounds.

use chain_exec::settle::marks;
use chain_exec::typed::{MarkClean, SettleCursorRecord};

use super::*;
use crate::read::days::key_days::{decode, encode, KeyDays, KEYS_MAGIC, KEYS_VERSION};

/// The index stepped at the chain's head until its read stops changing,
/// with the finalized block's state having applied day `fin`.
fn at_fin(ix: &mut DaysIndex, c: &Fake, fin: u32) -> Arc<DaysRead> {
    let mut r = ix.step(c, &[], None, fin);
    for _ in 0..64 {
        let next = ix.step(c, &[], None, fin);
        if !ix.building() && next == r {
            return next;
        }
        r = next;
    }
    panic!("the index didn't settle: {r:?}");
}

/// A change to the head block's state, as a later block's would make it.
fn plant(c: &mut Fake, f: impl FnOnce(&mut State)) {
    let head = c.head;
    f(&mut c.blocks.get_mut(&head).unwrap().state);
}

/// Days A to A + `days` - 1, each applied in its own round by every active
/// key: day d closes when d + 1 applies.
fn chain_of(list: &[RosterEntry], days: u32) -> Fake {
    let mut c = Fake::new(list.to_vec(), days + 2);
    for d in 0..days {
        day_by_day_one(&mut c, A + d, &[]);
    }
    c
}

/// Day `d`'s block in its round, taking `cands` in order, and a pass of
/// the index: day d applies.
fn block(c: &mut Fake, ix: &mut DaysIndex, d: u32, cands: Vec<TdhAttest>) {
    let head = c.head;
    c.build(head, u64::from(d) * SLOTS + 10, cands, 64);
    assert_eq!(c.current(&c.head), d, "day {d} applies in its round");
    ix.step(&*c, &[], None, 0);
}

/// Rule version 13's clean-up (`marks::clean`) on the head's state, with
/// MarkClean at `from` when absent and the settle's walk done through
/// `to`: at most `units` marks deleted, each day's from its list's end.
/// The marks it deleted.
fn clean(c: &mut Fake, from: u32, to: u32, units: u32) -> u32 {
    let rules = c.rules.clone();
    let mut deleted = 0;
    plant(c, |s| {
        if !chain_state::records::exists(&*s, &keys::mark_clean()).unwrap() {
            put(s, &keys::mark_clean(), &MarkClean { day: from, i: 0 }).unwrap();
        }
        let cursor = SettleCursorRecord { finished_day: to, ..SettleCursorRecord::default() };
        put(s, &keys::settle_cursor(), &cursor).unwrap();
        deleted = marks::clean(s, &rules, u64::MAX, units).unwrap().marks;
    });
    deleted
}

fn held(r: &DaysRead) -> Vec<u32> {
    r.keys.held(0, u32::MAX)
}

/// Six keys on each day's list, the sixth not active. A key with the
/// chain's mark signed the day, whichever root it attested and in whichever
/// round before the next day applied; one without it missed it, an ABSTAIN
/// and an inactive key on the list included; a key on no day's list
/// neither signed nor missed. A read gives only the days whose closing
/// apply the finalized state holds.
#[test]
fn a_keys_days_are_the_chains_marks_over_the_days_list() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 10, i != 5)).collect();
    let mut c = Fake::new(list, 8);
    let mut ix = DaysIndex::new();
    let slot = |d: u32| u64::from(d) * SLOTS + 10;
    let day = |d: u32| root(d as u8);
    // A: key 4 attests it late, in A + 1's round, before A + 1 applies.
    let cands = vec![c.att(A, slot(A), day(A), 2, &[0, 1, 2, 3])];
    block(&mut c, &mut ix, A, cands);
    // A + 1: key 2 abstains.
    let cands = vec![
        c.att(A, slot(A + 1), day(A), 2, &[4]),
        c.att(A + 1, slot(A + 1), ZERO32, 1, &[2]),
        c.att(A + 1, slot(A + 1), day(A + 1), 2, &[0, 1, 3, 4]),
    ];
    block(&mut c, &mut ix, A + 1, cands);
    // A + 2: key 3 abstains.
    let cands =
        vec![c.att(A + 2, slot(A + 2), ZERO32, 1, &[3]), c.att(A + 2, slot(A + 2), day(A + 2), 2, &[0, 1, 2, 4])];
    block(&mut c, &mut ix, A + 2, cands);
    // A + 3: key 4 attests another root than the one that passes.
    let cands =
        vec![c.att(A + 3, slot(A + 3), root(0xF3), 2, &[4]), c.att(A + 3, slot(A + 3), day(A + 3), 2, &[0, 1, 2, 3])];
    block(&mut c, &mut ix, A + 3, cands);
    let cands = vec![c.att(A + 4, slot(A + 4), day(A + 4), 2, &[0, 1, 2, 3, 4])];
    block(&mut c, &mut ix, A + 4, cands);
    // A + 4 applied: A to A + 3 closed, none of their closing applies final.
    let r = at_fin(&mut ix, &c, 0);
    assert!(r.keys.days.is_empty(), "nothing final: {:?}", r.keys);
    let r = at_fin(&mut ix, &c, A + 4);
    assert_eq!(held(&r), vec![A, A + 1, A + 2, A + 3]);
    let all = |k: u32| r.keys.of(&key(k), 0, u32::MAX);
    let every = KeyRecord { listed: 4, signed: vec![A, A + 1, A + 2, A + 3], missed: vec![] };
    assert_eq!(all(0), every);
    assert_eq!(all(1), every);
    let k2 = KeyRecord { listed: 4, signed: vec![A, A + 2, A + 3], missed: vec![A + 1] };
    assert_eq!(all(2), k2, "an ABSTAIN leaves no mark: a missed day");
    assert_eq!(all(3), KeyRecord { listed: 4, signed: vec![A, A + 1, A + 3], missed: vec![A + 2] });
    assert_eq!(all(4), every, "A late, in A + 1's round; A + 3 with another root: both signed");
    let k5 = KeyRecord { listed: 4, signed: vec![], missed: vec![A, A + 1, A + 2, A + 3] };
    assert_eq!(all(5), k5, "an inactive key is on the list: it missed each day");
    assert_eq!(all(9), KeyRecord::default(), "a key on no day's list");
    assert_eq!(r.keys.newest(), Some(A + 3));
    // A range: the days held in it alone.
    assert_eq!(r.keys.held(A + 1, A + 2), vec![A + 1, A + 2]);
    let k2 = KeyRecord { listed: 2, signed: vec![A + 2], missed: vec![A + 1] };
    assert_eq!(r.keys.of(&key(2), A + 1, A + 2), k2);
    assert_eq!(r.keys.of(&key(2), A + 9, A + 20), KeyRecord::default(), "a range past the record");
    // Only the closing applies the finalized state holds.
    let r = at_fin(&mut ix, &c, A + 2);
    assert_eq!(held(&r), vec![A, A + 1]);
}

/// A key that holds a mark of a day but isn't on that day's list (it
/// attested on a later round's list) neither signed nor missed it.
#[test]
fn a_mark_of_a_key_off_the_days_list_counts_neither_way() {
    let list: Vec<RosterEntry> = (0..4).map(|i| entry(i, i, 10, true)).collect();
    let mut c = chain_of(&list, 4);
    let n = typed::get::<typed::AttestDay, _>(&c.blocks[&c.head].state, &keys::attest_day(A + 1)).unwrap().keys;
    plant(&mut c, |s| {
        put(s, &keys::key_attest_at(A + 1, n), &typed::KeyAttestAt { key_id: key(7) }).unwrap();
        put(s, &keys::attest_day(A + 1), &typed::AttestDay { keys: n + 1 }).unwrap();
    });
    let r = at_fin(&mut DaysIndex::new(), &c, A + 3);
    assert_eq!(held(&r), vec![A, A + 1, A + 2]);
    assert_eq!(r.keys.of(&key(7), 0, u32::MAX), KeyRecord::default());
    assert_eq!(r.keys.of(&key(0), 0, u32::MAX).signed, vec![A, A + 1, A + 2]);
}

/// A day whose marks the chain has begun to delete when the node first
/// looks is never held, neither signed nor missed: rule version 13's
/// clean-up deletes a day's marks from its counted list's end, its
/// AttestDay last. A day whose counted list has a gap, or that the award
/// rule doesn't cover, isn't held either.
#[test]
fn a_day_whose_marks_are_going_or_uncovered_is_never_held() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 10, true)).collect();
    fn held_at(c: &Fake) -> Vec<u32> {
        held(&at_fin(&mut DaysIndex::new(), c, A + 5))
    }
    assert_eq!(held_at(&chain_of(&list, 6)), (A..A + 5).collect::<Vec<_>>(), "every closed day");
    // The clean-up done through A + 1, six marks a day.
    let mut c = chain_of(&list, 6);
    assert_eq!(clean(&mut c, A, A + 1, u32::MAX), 12);
    assert_eq!(held_at(&c), vec![A + 2, A + 3, A + 4]);
    // Then one of A + 2's marks, from the list's end.
    assert_eq!(clean(&mut c, A, A + 2, 1), 1);
    assert_eq!(held_at(&c), vec![A + 3, A + 4], "a day the clean-up is part-way through");
    // A counted list with a gap.
    let mut c = chain_of(&list, 6);
    plant(&mut c, |s| chain_state::records::remove(s, &keys::key_attest_at(A + 1, 1)).unwrap());
    assert_eq!(held_at(&c), vec![A, A + 2, A + 3, A + 4]);
    // A day the award rule doesn't cover.
    let mut c = chain_of(&list, 6);
    c.uncovered.insert(A + 3);
    assert_eq!(held_at(&c), vec![A, A + 1, A + 2, A + 4]);
}

/// A settle's start that deletes a day's marks whole (before rule version
/// 13, or under a rule set without its bounded start), MarkClean standing
/// at an earlier day: the day isn't held, never a day every key missed.
#[test]
fn a_day_whose_marks_a_start_deleted_is_never_a_day_every_key_missed() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 10, true)).collect();
    let mut c = chain_of(&list, 6);
    let n = typed::get::<typed::AttestDay, _>(&c.blocks[&c.head].state, &keys::attest_day(A + 2)).unwrap().keys;
    assert_eq!(n, 6);
    plant(&mut c, |s| {
        put(s, &keys::mark_clean(), &MarkClean { day: A, i: 0 }).unwrap();
        let cursor = SettleCursorRecord { finished_day: A + 2, ..SettleCursorRecord::default() };
        put(s, &keys::settle_cursor(), &cursor).unwrap();
        // The start's deletion (`settle::clear_marks`): each mark and its
        // place in the list, then the count.
        for i in 0..n {
            let at = keys::key_attest_at(A + 2, i);
            let k = typed::get::<typed::KeyAttestAt, _>(&*s, &at).unwrap().key_id;
            chain_state::records::remove(s, &at).unwrap();
            chain_state::records::remove(s, &keys::key_attest(A + 2, &k)).unwrap();
        }
        chain_state::records::remove(s, &keys::attest_day(A + 2)).unwrap();
    });
    let r = at_fin(&mut DaysIndex::new(), &c, A + 5);
    assert_eq!(held(&r), vec![A, A + 1, A + 3, A + 4]);
    assert_eq!(r.keys.of(&key(0), 0, u32::MAX).missed, Vec::<u32>::new());
}

/// A day copied when its next day applied in one block, then the head's
/// chain applied that day in another: dropped, and copied again from the
/// new branch, its closing block and its marks. Key 5 (not active) never
/// attests A + 1 on the first branch; on the second it attests it late, in
/// A + 2's round before A + 2 applies.
#[test]
fn a_day_closed_on_a_branch_the_chain_left_is_copied_again() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 10, i != 5)).collect();
    let mut c = chain_of(&list, 3);
    let first = c.head;
    let mut ix = DaysIndex::new();
    fn closed(r: &DaysRead, d: u32) -> Option<B32> {
        r.keys.days.iter().find(|k| k.day == d).map(|k| k.closed_by)
    }
    let r = at_fin(&mut ix, &c, A + 2);
    assert_eq!(closed(&r, A + 1), Some(first));
    assert_eq!(r.keys.of(&key(5), A + 1, A + 1).missed, vec![A + 1]);
    // A + 2 applied again, in another block on the same parent.
    let parent = c.blocks[&first].parent;
    let slot = u64::from(A + 2) * SLOTS + 11;
    let cands = vec![
        c.att(A + 1, slot, root((A + 1) as u8), 2, &[5]),
        c.att(A + 2, slot, root((A + 2) as u8), 2, &[0, 1, 2, 3, 4]),
    ];
    let second = c.build(parent, slot, cands, 64);
    assert_ne!(first, second);
    assert_eq!(c.current(&second), A + 2);
    let r = at_fin(&mut ix, &c, A + 2);
    assert_eq!(closed(&r, A + 1), Some(second), "closed by the head's chain's apply");
    assert_eq!(held(&r), vec![A, A + 1]);
    assert_eq!(r.keys.of(&key(5), A + 1, A + 1).signed, vec![A + 1], "the new branch's marks");
}

/// A read gives a kept day only once its closing apply is final: within
/// the index's applied days, when the head's chain's apply is the block
/// the day was copied after (one whose closing apply the index holds in
/// another block, or doesn't hold yet, being found again after a reorg,
/// waits); past them, when a read gave it before or `step` found that
/// block on the finalized chain, neither so for a day never checked.
#[test]
fn a_kept_day_is_given_only_after_the_closing_apply_it_was_copied_after() {
    fn kept(d: u32, by: u8) -> (u32, Arc<DayKeys>) {
        let (closed_by, closed_at) = ([by; 32], u64::from(by));
        (d, Arc::new(DayKeys { day: d, closed_by, closed_at, listed: vec![key(0)], signed: vec![1] }))
    }
    fn at(by: u8) -> AppliedDay {
        AppliedDay { block: [by; 32], ..AppliedDay::default() }
    }
    let mut k = KeyDays::of_days([kept(A, 1), kept(A + 10, 2), kept(A + 11, 3), kept(A + 12, 4)].into());
    // The head's TDH day A + 13: the applied days A + 7 to A + 13.
    let mut applied: BTreeMap<u32, AppliedDay> = [(A + 11, at(2)), (A + 12, at(9))].into();
    assert_eq!(k.read(A + 13, &applied).held(0, u32::MAX), vec![A + 10]);
    applied.insert(A + 12, at(3));
    applied.insert(A + 13, at(4));
    assert_eq!(k.read(A + 13, &applied).held(0, u32::MAX), vec![A + 10, A + 11, A + 12]);
    // And final: the finalized state applied A + 12, not A + 13.
    assert_eq!(k.read(A + 12, &applied).held(0, u32::MAX), vec![A + 10, A + 11]);
}

/// A day read back from the file whose closing apply is older than the
/// index's applied days is given only once its closing block is found at
/// its height on the finalized chain: one closed by a block the chain
/// never held (a branch it left while the node was stopped, or another
/// chain's file) is dropped, never a day every key missed.
#[test]
fn a_day_read_back_is_given_only_once_its_closing_block_is_on_the_chain() {
    let dir = std::env::temp_dir().join(format!("key-days-checked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list: Vec<RosterEntry> = (0..4).map(|i| entry(i, i, 10, true)).collect();
    let mut c = chain_of(&list, 10);
    c.final_height = c.blocks[&c.head].height - 3;
    assert_eq!(clean(&mut c, A, A + 9, u32::MAX), 40, "every mark gone: the days held come from the file");
    // Day A closed by the chain's apply of A + 1, at height 2; day A + 1
    // by a block the chain never held, at height 3, every key missed.
    let (closing, _, _) = c.export_at(2).unwrap();
    assert_eq!(c.current(&closing), A + 1);
    let mut listed: Vec<B32> = (0..4).map(key).collect();
    listed.sort_unstable();
    let kept = |day: u32, closed_by: B32, closed_at: u64, signed: u8| {
        (day, Arc::new(DayKeys { day, closed_by, closed_at, listed: listed.clone(), signed: vec![signed] }))
    };
    let file: BTreeMap<u32, Arc<DayKeys>> = [kept(A, closing, 2, 0b1111), kept(A + 1, [0x77; 32], 3, 0)].into();
    crate::store::file::write_checked(&dir.join(KEYS_FILE), KEYS_MAGIC, KEYS_VERSION, &encode(&file)).unwrap();
    let r = at_fin(&mut DaysIndex::in_dir(&dir), &c, A + 9);
    assert_eq!(held(&r), vec![A], "A + 1's closing block isn't the chain's");
    assert_eq!(r.keys.of(&key(0), 0, u32::MAX), KeyRecord { listed: 1, signed: vec![A], missed: vec![] });
    let _ = std::fs::remove_dir_all(&dir);
}

/// A day past the index's applied days whose closing block is above the
/// finalized one waits: the head's chain may still leave that block, so it
/// isn't looked up yet. Once final, the day is given when the block is the
/// chain's at its height, and dropped when the chain left it.
#[test]
fn a_day_whose_closing_block_isnt_final_waits_for_it() {
    let list: Vec<RosterEntry> = (0..4).map(|i| entry(i, i, 10, true)).collect();
    let mut c = chain_of(&list, 3);
    let none: BTreeMap<u32, AppliedDay> = BTreeMap::new();
    // Day A closed by the chain's apply of A + 1, at height 2.
    let (closing, _, _) = c.export_at(2).unwrap();
    let kept = || {
        let k = DayKeys { day: A, closed_by: closing, closed_at: 2, listed: vec![key(0)], signed: vec![1] };
        KeyDays::of_days([(A, Arc::new(k))].into())
    };
    let given = |k: &mut KeyDays| k.read(A + 1, &none).held(0, u32::MAX);
    // The block stays the chain's: given once final.
    let mut k = kept();
    c.final_height = 1;
    k.step(&c, A + 2, &none);
    c.final_height = 2;
    k.step(&c, A + 2, &none);
    assert_eq!(given(&mut k), vec![A], "final, and the chain's");
    // The chain leaves it while it waits: A + 1 applied again in another
    // block on A's, which becomes final.
    let mut k = kept();
    c.final_height = 1;
    k.step(&c, A + 2, &none);
    let parent = c.blocks[&closing].parent;
    let slot = u64::from(A + 1) * SLOTS + 11;
    let cands = vec![c.att(A + 1, slot, root((A + 1) as u8), 2, &[0, 1, 2, 3])];
    let other = c.build(parent, slot, cands, 64);
    assert_eq!((c.current(&other), c.blocks[&other].height), (A + 1, 2));
    c.final_height = 2;
    k.step(&c, A + 1, &none);
    assert_eq!(given(&mut k), Vec::<u32>::new(), "a block the chain left, never looked up before it was final");
}

/// The newest 64 days are kept, and a restart reads them back from the
/// file though the chain has deleted every mark: each day past the
/// index's applied days given again once its closing block is found on
/// the finalized chain.
#[test]
fn the_newest_64_days_outlive_a_restart() {
    let dir = std::env::temp_dir().join(format!("key-days-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list: Vec<RosterEntry> = (0..4).map(|i| entry(i, i, 10, true)).collect();
    let n = KEY_DAYS_KEPT as u32 + 6;
    let mut c = Fake::new(list, n + 2);
    let mut ix = DaysIndex::in_dir(&dir);
    for d in 0..n {
        day_by_day_one(&mut c, A + d, &[]);
        // The finalized block three below the head.
        c.final_height = c.blocks[&c.head].height.saturating_sub(3);
        ix.step(&c, &[], None, A + d);
    }
    let r = at_fin(&mut ix, &c, A + n - 1);
    let want: Vec<u32> = (A + n - 65..A + n - 1).collect();
    assert_eq!((want.len(), held(&r)), (64, want), "the newest 64");
    drop(ix);
    assert_eq!(clean(&mut c, A, A + n - 1, u32::MAX), 4 * n, "every mark gone");
    let mut again = DaysIndex::in_dir(&dir);
    let back = at_fin(&mut again, &c, A + n - 1);
    assert_eq!(back.keys, r.keys, "the same days, from the file");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The file's payload reads back whole, and refuses more days than are
/// kept, a list out of order and bytes left over.
#[test]
fn the_keys_file_reads_back_and_refuses_what_it_never_writes() {
    fn day(d: u32, ks: &[u32], signed: u8) -> Arc<DayKeys> {
        let listed = ks.iter().map(|k| key(*k)).collect();
        Arc::new(DayKeys { day: d, closed_by: [d as u8; 32], closed_at: u64::from(d), listed, signed: vec![signed] })
    }
    let days: BTreeMap<u32, Arc<DayKeys>> = [(A, day(A, &[0, 1, 2], 0b101)), (A + 1, day(A + 1, &[1], 0))].into();
    let bytes = encode(&days);
    assert_eq!(decode(&bytes), Some(days.clone()));
    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(decode(&extra), None, "bytes left over");
    let unordered: BTreeMap<u32, Arc<DayKeys>> = [(A, day(A, &[2, 1], 0))].into();
    assert_eq!(decode(&encode(&unordered)), None, "a list out of order");
    let many: BTreeMap<u32, Arc<DayKeys>> = (0..=KEY_DAYS_KEPT as u32).map(|d| (d, day(d, &[0], 1))).collect();
    assert_eq!(decode(&encode(&many)), None, "more days than are kept");
    let kept: BTreeMap<u32, Arc<DayKeys>> = (0..KEY_DAYS_KEPT as u32).map(|d| (d, day(d, &[0], 1))).collect();
    assert_eq!(decode(&encode(&kept)).map(|m| m.len()), Some(KEY_DAYS_KEPT));
    // What a day says of a key.
    let d = day(A, &[0, 1, 2], 0b101);
    assert_eq!(
        (d.signed_by(&key(0)), d.signed_by(&key(1)), d.signed_by(&key(2))),
        (Some(true), Some(false), Some(true))
    );
    assert_eq!(d.signed_by(&key(3)), None);
}
