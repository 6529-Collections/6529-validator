//! The [`Store`] interface's answers, as every implementation must give
//! them: [`all`] runs each check on a fresh store from `make`. The memory
//! store runs it, and so does the disk store, beside its crash tests, which
//! check the promises a crash tests (the module doc of `store`).

use chain_block::frame::Beside;
use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::{Actor, Lists, TdhLeaf};
use chain_state::state::{Diff, StateView};
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::B32;

use super::{
    AnchorRecord, Blob, BlockRecord, Finalized, InvalidRecord, Known, Log, Store, StoreError, TdhChunk, TdhList,
};
use crate::sm::forkchoice::{Mark, Saved};

/// Every check, each on a store `make` gives fresh.
pub(crate) fn all<S: Store>(make: &mut dyn FnMut() -> S) {
    a_fresh_store_repaired_nothing(&make());
    the_anchor_is_written_once(&mut make());
    blocks_are_found_by_root_slot_and_day(&mut make());
    a_root_is_valid_or_invalid_never_both(&mut make());
    commits_go_in_order_from_the_anchor(&mut make());
    lists_are_kept_by_day_and_root(&mut make());
    retired_tdh_lists_are_read_by_chunk(&mut make());
    a_certificate_is_kept_once_an_epoch(&mut make());
    fork_choices_writes_merge_their_marks(&mut make());
    blobs_and_logs_keep_opaque_bytes(&mut make());
    a_sealed_day_takes_no_more_blocks(&mut make());
}

fn root(n: u8) -> B32 {
    [n; 32]
}

/// A block of day `day` at `slot` and `height` on `parent`, its Beside
/// told apart from every other block's: `height` leaves in its history and
/// its root as the TDH hash.
pub(crate) fn record(n: u8, parent: B32, slot: u64, height: u64, day: u32) -> BlockRecord {
    let mut beside = Beside::new();
    for i in 0..height {
        beside.history.push([i as u8; 32]);
    }
    beside.tdh_export_hash = root(n);
    BlockRecord { root: root(n), parent, slot, height, day, beside }
}

fn refused<T: core::fmt::Debug>(r: Result<T, StoreError>) -> bool {
    matches!(r, Err(StoreError::Refused(_)))
}

fn the_anchor_is_written_once(s: &mut dyn Store) {
    assert_eq!(s.anchor(), None);
    let a = AnchorRecord { chain_activation_id: root(1), root: root(2), genesis_files_root: root(3) };
    s.put_anchor(a).unwrap();
    s.put_anchor(a).unwrap();
    assert_eq!(s.anchor(), Some(a));
    assert!(refused(s.put_anchor(AnchorRecord { root: root(9), ..a })), "another anchor");
    assert_eq!(s.anchor(), Some(a));
}

fn blocks_are_found_by_root_slot_and_day(s: &mut dyn Store) {
    // Two blocks at slot 5, one at slot 3, the slot-5 pair on day 10 and
    // the other on day 9.
    let (a, b, c) = (record(3, root(0), 3, 1, 9), record(7, root(3), 5, 2, 10), record(5, root(3), 5, 2, 10));
    for (r, bytes) in [(&a, b"a".as_slice()), (&b, b"b"), (&c, b"c")] {
        s.put_block(r, bytes).unwrap();
    }
    s.put_block(&b, b"b").unwrap();
    assert!(refused(s.put_block(&b, b"other")), "other bytes under a held root");
    assert_eq!(s.known(&root(7)), Some(Known::Valid(b.info())));
    assert_eq!(s.beside(&root(7)).unwrap(), Some(b.beside.clone()));
    assert_eq!(s.beside(&root(8)).unwrap(), None);
    assert_eq!(s.block_bytes(&root(7)).unwrap(), Some(b"b".to_vec()));
    assert_eq!(s.block_bytes(&root(8)).unwrap(), None);
    let mut at5 = s.roots_at(5);
    at5.sort_unstable();
    assert_eq!(at5, [root(5), root(7)]);
    assert_eq!(s.roots_of_day(10), [root(5), root(7)], "by (slot, root)");
    assert_eq!(s.roots_of_day(9), [root(3)]);
    let above: Vec<B32> = s.valid_above(3).iter().map(|r| r.root).collect();
    assert_eq!(above, [root(5), root(7)], "above the slot, in (slot, root) order");
    let all: Vec<B32> = s.valid_above(0).iter().map(|r| r.root).collect();
    assert_eq!(all, [root(3), root(5), root(7)]);
}

fn a_root_is_valid_or_invalid_never_both(s: &mut dyn Store) {
    // 2.8: execution marks a root invalid; a bad copy never does, so the
    // store has no call for one.
    let bad = InvalidRecord {
        root: root(4),
        parent: root(1),
        slot: 6,
        day: 10,
        reject: Some(Reject::header(codes::EXECUTION_MISMATCH, 8)),
    };
    s.put_invalid(&bad).unwrap();
    s.put_invalid(&bad).unwrap();
    assert_eq!(s.known(&root(4)), Some(Known::Invalid(bad)));
    assert!(refused(s.put_block(&record(4, root(1), 6, 2, 10), b"x")), "valid after invalid");
    assert!(refused(s.put_invalid(&InvalidRecord { reject: None, ..bad })), "another invalid record");
    s.put_block(&record(6, root(1), 6, 2, 10), b"y").unwrap();
    assert!(refused(s.put_invalid(&InvalidRecord { root: root(6), ..bad })), "invalid after valid");
    assert_eq!(s.roots_at(6), [root(6)], "an invalid root is no block");
    assert_eq!(s.block_bytes(&root(4)).unwrap(), None);
    // An older release's verdict for header field 2 alone (a rule version
    // its schedule didn't hold): the valid record takes its place.
    let rv = InvalidRecord { root: root(8), reject: chain_block::validity::Invalid::RuleVersion.reject(), ..bad };
    assert!(rv.is_rule_version() && !bad.is_rule_version());
    s.put_invalid(&rv).unwrap();
    s.put_block(&record(8, root(1), 6, 2, 10), b"z").unwrap();
    assert!(matches!(s.known(&root(8)), Some(Known::Valid(_))), "valid over the rule version's verdict");
    assert_eq!(s.block_bytes(&root(8)).unwrap().as_deref(), Some(&b"z"[..]));
    assert!(refused(s.put_invalid(&rv)), "and no invalid record after it");
    // 2.8 step 7's verdict, which gives no P61 code, against an older
    // release's own TDH day: judged again too, and a valid record takes
    // its place.
    let step7 = InvalidRecord { root: root(9), reject: None, ..bad };
    assert!(step7.judged_again() && !bad.judged_again());
    s.put_invalid(&step7).unwrap();
    s.put_block(&record(9, root(1), 6, 2, 10), b"w").unwrap();
    assert!(matches!(s.known(&root(9)), Some(Known::Valid(_))), "valid over step 7's verdict");
}

/// A diff that writes `n` under one key.
fn diff(n: u8) -> Diff {
    let mut d = Diff::new();
    d.insert(vec![0x0C, 0x01, 7], Some(vec![0x0C, 0x01, 0, n]));
    d
}

fn commits_go_in_order_from_the_anchor(s: &mut dyn Store) {
    let (anchor, b1, b2, side) = (
        record(1, [0; 32], 0, 0, 9),
        record(2, root(1), 1, 1, 9),
        record(3, root(2), 2, 2, 9),
        record(4, root(1), 1, 1, 9),
    );
    for r in [&anchor, &b1, &b2, &side] {
        s.put_block(r, &[r.root[0]]).unwrap();
    }
    assert_eq!(s.finalized(), None);
    assert!(refused(s.commit_finalized(&root(2), 1, &diff(1))), "a first commit that isn't the anchor's");
    s.commit_finalized(&root(1), 0, &diff(0)).unwrap();
    assert_eq!(s.finalized(), Some(Finalized { height: 0, root: root(1) }));
    assert!(refused(s.commit_finalized(&root(3), 2, &diff(2))), "a grandchild");
    assert!(refused(s.commit_finalized(&root(2), 2, &diff(2))), "another height than its block's");
    assert!(refused(s.commit_finalized(&root(9), 1, &diff(2))), "a block the store doesn't hold");
    s.commit_finalized(&root(2), 1, &diff(1)).unwrap();
    assert!(refused(s.commit_finalized(&root(4), 1, &diff(4))), "a sibling of the finalized block");
    s.commit_finalized(&root(3), 2, &diff(2)).unwrap();
    assert_eq!(s.finalized(), Some(Finalized { height: 2, root: root(3) }));
    assert_eq!(s.finalized_state().get(&[0x0C, 0x01, 7]).unwrap(), Some(vec![0x0C, 0x01, 0, 2]));
    // Every block's Beside comes back after finalization, below the
    // finalized height too.
    for r in [&anchor, &b1, &b2, &side] {
        assert_eq!(s.beside(&r.root).unwrap(), Some(r.beside.clone()), "{:?}", r.root);
        assert_eq!(s.known(&r.root), Some(Known::Valid(r.info())));
    }
    let mut bad = Diff::new();
    bad.insert(vec![0x0C], Some(vec![0x0C, 0x01, 0, 0]));
    let held = (s.finalized(), s.finalized_state().roots());
    s.put_block(&record(5, root(3), 3, 3, 9), b"5").unwrap();
    assert!(matches!(s.commit_finalized(&root(5), 3, &bad), Err(StoreError::State(_))), "a key with no family");
    assert_eq!((s.finalized(), s.finalized_state().roots()), held, "a refused commit writes nothing");
}

fn entry(n: u8) -> RosterEntry {
    RosterEntry { key_id: [n; 32], pubkey: [n; 48], account: [n; 32], weight: u64::from(n), first: false, active: true }
}

fn lists_are_kept_by_day_and_root(s: &mut dyn Store) {
    // Two forks keep two lists of one day under two roots (8.1); dropping
    // one leaves the other.
    let (a, b) = (vec![entry(1), entry(2)], vec![entry(1)]);
    s.put_roster(10, &root(1), &a).unwrap();
    s.put_roster(10, &root(2), &b).unwrap();
    s.put_roster(10, &root(1), &a).unwrap();
    assert!(refused(s.put_roster(10, &root(1), &b)), "another list under a held key");
    assert_eq!(s.roster(10, &root(1)), Some(a.as_slice()));
    assert_eq!(s.rosters(), [(10, root(1)), (10, root(2))]);
    // Each list is found by its day and LT-sum top too (rule version 19).
    let top = |l: &[RosterEntry]| chain_exec::consensus::roster::top_of(l).unwrap();
    assert_eq!((s.roster_at(10, &top(&a)), s.roster_at(10, &top(&b))), (Some(root(1)), Some(root(2))));
    assert_eq!((s.roster_at(11, &top(&a)), s.roster_at(10, &root(1))), (None, None), "another day, another top");
    s.drop_roster(10, &root(1)).unwrap();
    s.drop_roster(10, &root(1)).unwrap();
    assert_eq!((s.roster(10, &root(1)), s.roster(10, &root(2))), (None, Some(b.as_slice())));
    assert_eq!((s.roster_at(10, &top(&a)), s.roster_at(10, &top(&b))), (None, Some(root(2))));
    let leaf = TdhLeaf { wallet: [7; 20], cid: [8; 32], identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 };
    let lists = Lists { leaves: vec![leaf], ..Lists::default() };
    s.put_tdh(9, &root(3), &lists).unwrap();
    assert!(refused(s.put_tdh(9, &root(3), &Lists::default())), "other TDH lists under a kept key");
    assert_eq!((s.tdh(9, &root(3)), s.tdh_days()), (Some(&lists), vec![(9, root(3))]));
    s.drop_tdh(9, &root(3)).unwrap();
    assert_eq!((s.tdh(9, &root(3)), s.tdh_days()), (None, vec![]));
}

/// TDH lists of several chunks each, the last chunk of each short, the
/// change list empty, and actors with full lists.
pub(crate) fn chunked_lists() -> Lists {
    let leaf = |i: u32| TdhLeaf {
        wallet: [&i.to_be_bytes()[..], &[0u8; 16][..]].concat().try_into().unwrap(),
        cid: [(i % 7) as u8; 32],
        identity_tdh: u64::from(i) * 3,
        wallet_tdh: u64::from(i),
        wallet_count: 1,
    };
    let addr = |i: u32| -> [u8; 20] {
        [&[1u8, 2, 3, 4][..], &i.to_be_bytes()[..], &[0u8; 12][..]].concat().try_into().unwrap()
    };
    let actor = |i: u32| Actor {
        wallet: addr(i),
        registrations: i,
        registered_to: (0..16).map(|j| addr(1_000 + j)).collect(),
        revoked_from: (0..(i % 17)).map(|j| addr(2_000 + j)).collect(),
    };
    Lists {
        leaves: (0..600).map(leaf).collect(),
        changes: vec![],
        pairs: (0..257).map(|i| (addr(i), addr(i + 5_000))).collect(),
        actors: (0..33).map(actor).collect(),
    }
}

/// Every chunk of every list of `lists`, as the store answers it, against
/// the lists themselves; and one past each end.
pub(crate) fn same_chunks(s: &dyn Store, day: u32, root: &B32, lists: &Lists) {
    assert_eq!(s.tdh_lens(day, root).unwrap(), TdhList::lens(lists));
    for list in TdhList::ALL {
        let chunks = list.len_in(lists).div_ceil(list.chunk() as usize) as u32;
        for i in 0..=chunks {
            assert_eq!(s.tdh_chunk(day, root, list, i).unwrap(), TdhChunk::of(lists, list, i), "{list:?} {i}");
        }
    }
}

fn retired_tdh_lists_are_read_by_chunk(s: &mut dyn Store) {
    // P61 3.5, chain-tdh-lists: 256 wallets, changes or pairs a chunk, 32
    // actors; chunk i from i times the size, the last what is left.
    let lists = chunked_lists();
    assert_eq!(TdhList::lens(&lists), Some([600, 0, 257, 33]));
    let w = TdhChunk::of(&lists, TdhList::Wallets, 2).unwrap();
    assert_eq!(w, TdhChunk::Wallets(lists.leaves[512..].to_vec()));
    assert_eq!(TdhChunk::of(&lists, TdhList::Actors, 1).map(|c| c.len()), Some(1));
    assert_eq!(TdhChunk::of(&lists, TdhList::Changes, 0), None, "an empty list has no chunk");
    s.put_tdh(9, &lists_root(), &lists).unwrap();
    s.put_tdh(8, &root(4), &Lists::default()).unwrap();
    same_chunks(s, 9, &lists_root(), &lists);
    // Retired: out of memory, the same chunks and lists from disk.
    assert!(s.retire_tdh(9, &lists_root()).unwrap());
    assert!(s.retire_tdh(9, &lists_root()).unwrap(), "retired already");
    assert!(!s.retire_tdh(9, &root(5)).unwrap(), "a key the store doesn't keep");
    assert_eq!((s.tdh(9, &lists_root()), s.tdh_days()), (None, vec![(8, root(4))]));
    assert_eq!(s.tdh_kept(), [(8, root(4)), (9, lists_root())]);
    same_chunks(s, 9, &lists_root(), &lists);
    assert_eq!(s.tdh_read(9, &lists_root()).unwrap(), Some(lists.clone()));
    s.put_tdh(9, &lists_root(), &lists).unwrap();
    assert_eq!(s.tdh(9, &lists_root()), None, "the same lists again stay retired");
    assert!(refused(s.put_tdh(9, &lists_root(), &Lists::default())), "other lists under a retired key");
    // A key the store doesn't keep.
    let none = (s.tdh_lens(9, &root(5)).unwrap(), s.tdh_chunk(9, &root(5), TdhList::Wallets, 0).unwrap());
    assert_eq!((none, s.tdh_read(9, &root(5)).unwrap()), ((None, None), None));
    s.drop_tdh(9, &lists_root()).unwrap();
    assert_eq!((s.tdh_kept(), s.tdh_read(9, &lists_root()).unwrap()), (vec![(8, root(4))], None));
}

/// The key the chunked lists are kept under.
pub(crate) fn lists_root() -> B32 {
    root(3)
}

fn a_certificate_is_kept_once_an_epoch(s: &mut dyn Store) {
    s.put_cert(4, b"cert").unwrap();
    s.put_cert(4, b"cert").unwrap();
    assert!(refused(s.put_cert(4, b"other")));
    s.put_cert(2, b"two").unwrap();
    assert_eq!((s.cert(4), s.cert(3), s.certs()), (Some(b"cert".to_vec()), None, vec![2, 4]));
}

fn fork_choices_writes_merge_their_marks(s: &mut dyn Store) {
    // 8.8: a write with no marks keeps the last write's.
    let cp = |e: u64, n: u8| ChainCheckpoint { epoch: e, root: root(n) };
    let first = Saved {
        justified: cp(1, 1),
        finalized: cp(0, 1),
        unrealized_justified: cp(1, 1),
        unrealized_finalized: cp(0, 1),
        time_ms: 10,
        marks: Some(vec![(root(5), Mark::Chain)]),
    };
    assert_eq!(s.saved(), None);
    s.put_saved(&first).unwrap();
    let next = Saved { justified: cp(2, 2), time_ms: 20, marks: None, ..first.clone() };
    s.put_saved(&next).unwrap();
    assert_eq!(s.saved(), Some(Saved { marks: first.marks.clone(), ..next.clone() }));
    let cleared = Saved { marks: Some(vec![]), ..next.clone() };
    s.put_saved(&cleared).unwrap();
    assert_eq!(s.saved(), Some(cleared));
}

fn blobs_and_logs_keep_opaque_bytes(s: &mut dyn Store) {
    s.put_blob(Blob::Holding, b"one").unwrap();
    s.put_blob(Blob::Holding, b"two").unwrap();
    s.put_blob(Blob::Bundle(root(9)), b"bundle").unwrap();
    assert_eq!(s.blob(Blob::Holding).unwrap(), Some(b"two".to_vec()));
    assert_eq!(s.blobs(), [Blob::Holding, Blob::Bundle(root(9))]);
    s.delete_blob(Blob::Bundle(root(9))).unwrap();
    s.delete_blob(Blob::Bundle(root(9))).unwrap();
    assert_eq!((s.blob(Blob::Bundle(root(9))).unwrap(), s.blobs()), (None, vec![Blob::Holding]));
    assert!(s.read_log(Log::Votes(10)).unwrap().records.is_empty());
    s.append(Log::Votes(10), b"a").unwrap();
    s.append(Log::Votes(10), b"").unwrap();
    s.append(Log::Votes(11), b"c").unwrap();
    assert_eq!(s.read_log(Log::Votes(10)).unwrap().records, [b"a".to_vec(), vec![]]);
    assert_eq!(s.logs(), [Log::Votes(10), Log::Votes(11)]);
    s.delete_log(Log::Votes(10)).unwrap();
    assert_eq!(s.logs(), [Log::Votes(11)]);
}

fn a_sealed_day_takes_no_more_blocks(s: &mut dyn Store) {
    // A day at or below finality is sealed: its blocks stay readable, and
    // nothing more is written to it.
    let b = record(2, root(1), 1, 1, 9);
    s.put_block(&b, b"b").unwrap();
    assert!(!s.is_sealed(9));
    assert!(refused(s.scrub(9)), "a scrub of a day not sealed");
    s.seal(9).unwrap();
    s.seal(9).unwrap();
    assert!(s.is_sealed(9));
    s.scrub(9).unwrap();
    assert_eq!(s.block_bytes(&root(2)).unwrap(), Some(b"b".to_vec()));
    assert!(matches!(s.put_block(&record(3, root(1), 2, 1, 9), b"c"), Err(StoreError::Sealed(9))));
    assert!(matches!(s.put_block(&b, b"b"), Err(StoreError::Sealed(9))), "even a block it holds");
    let late = InvalidRecord { root: root(4), parent: root(1), slot: 3, day: 9, reject: None };
    assert!(matches!(s.put_invalid(&late), Err(StoreError::Sealed(9))));
    s.put_block(&record(5, root(2), 4, 2, 10), b"d").unwrap();
}

fn a_fresh_store_repaired_nothing(s: &dyn Store) {
    assert_eq!(*s.opened(), super::OpenReport::default(), "a new folder has nothing to cut, remove or report");
    assert!(s.opened().damaged_days.is_empty());
}
