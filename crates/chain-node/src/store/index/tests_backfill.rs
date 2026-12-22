//! The ratings backfill (backfill.rs) on index folders as a release before
//! ratings named their targets left them (made-up blocks: each block's
//! extra.log record names nobody, as that release wrote it, and there is no
//! ratings.log): the ratings named from the store's blocks, highest first
//! within an open's budget; extra.log written again with every handle
//! closed and a later release's records kept; each block recorded only once
//! its names are on disk; and what a failed move or a failed open of the
//! logs leaves.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::backfill::{backfill_after_open, backfill_ratings, Backfilled, Budget, Fault};
use super::tests_signer::{b32, nft_send, orphan_frames, rating, read_block, store_with, tempdir, word};
use super::*;
use crate::store::mem::MemStore;

const RATER: B32 = [0xe1; 32];
const RATED: B32 = [0xe2; 32];

/// A budget of `blocks` blocks and more time than a test takes.
fn budget(blocks: usize) -> Budget {
    Budget { blocks, time: Duration::from_secs(3_600) }
}

/// A block's extra.log record as a release before ratings named their
/// targets wrote it: who paid each fee known, no rating's target named.
fn old_record() -> extra::BlockExtra {
    extra::BlockExtra { fee_payers_known: true, ..extra::BlockExtra::default() }
}

/// A block's operations: RATER rates RATED.
fn rates() -> Vec<(Op, B32)> {
    vec![(rating(RATED), RATER)]
}

/// RATER rates a wave: a rating that names no identity.
fn wave_rating() -> Op {
    let Op::RatingSet(r) = rating(b32(0x77)) else { unreachable!("rating makes a RATING_SET") };
    Op::RatingSet(chain_tx::ops::RatingSet { target_kind: chain_tx::ops::TARGET_WAVE, ..r })
}

/// An index folder at `name` as that release left it, final throughout:
/// block `h` (1 to `blocks.len()`) holds `blocks[h - 1]`'s operations,
/// with [`old_record`] as its extra.log record; no ratings.log. And a
/// store holding every block.
fn earlier(name: &str, blocks: &[Vec<(Op, B32)>]) -> (PathBuf, MemStore) {
    let dir = tempdir(name);
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        for (h, ops) in (1u8..).zip(blocks) {
            let mut b = read_block(h, h - 1, u64::from(h), ops);
            b.extra = old_record().into();
            ix.kept(b).unwrap();
        }
        let roots: Vec<B32> = (1u8..).take(blocks.len()).map(b32).collect();
        ix.finalized(&roots, &[]).unwrap();
    }
    std::fs::remove_file(dir.join(disk::RATINGS)).unwrap();
    let held: Vec<(u8, &[(Op, B32)])> = (1u8..).zip(blocks).map(|(h, ops)| (h, ops.as_slice())).collect();
    (dir, store_with(&held))
}

/// The heights of the rows listed under `a`, newest first.
fn listed(ix: &Index, a: &B32) -> Vec<u64> {
    let (rows, _) = ix.txs_page(a, &BTreeSet::<B32>::new(), None, 50);
    rows.iter().map(|at| ix.block(&at.root).unwrap().height).collect()
}

fn ratings_len(dir: &Path) -> u64 {
    std::fs::metadata(dir.join(disk::RATINGS)).unwrap().len()
}

fn append(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    std::fs::OpenOptions::new().append(true).open(path).unwrap().write_all(bytes).unwrap();
}

/// The blocks an earlier release kept with ratings, highest first, have
/// their targets named from the store's bytes: listed under the identity
/// rated, extra.log written again with the names, and every block read
/// recorded in ratings.log with one sync, a wave rating's (which names
/// nobody) too. The gap closes at once and stays closed at the next open,
/// which has nothing to read; the old record's other rows stay.
#[test]
fn a_backfill_names_the_ratings_an_earlier_release_kept() {
    let other = vec![(nft_send(word(0xb1)), [0; 32])];
    let (dir, st) = earlier("bf-named", &[rates(), rates(), vec![(wave_rating(), RATER)], other]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), ix.ratings_due()), (Some(4), vec![b32(3), b32(2), b32(1)]));
    assert_eq!(listed(&ix, &RATED), Vec::<u64>::new(), "named nowhere yet");
    let done = backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!(done, Backfilled { blocks: 3, ratings: 2, rewritten: true, ..Backfilled::default() });
    assert_eq!(ix.extra_rewrites, 1, "extra.log written again once");
    assert_eq!(ix.files.as_ref().unwrap().rated_syncs, 1, "one sync for the three records");
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![2, 1]));
    assert!(ix.block(&b32(1)).unwrap().extra.fee_payers_known, "the old record's rows stay");
    drop(ix);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![2, 1]), "from the files");
    assert!(ix.ratings_due().is_empty());
    assert_eq!(backfill_ratings(&mut ix, &MemStore::new(), Budget::OPEN).unwrap(), Backfilled::default());
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An open's budget reads the highest blocks first and leaves the rest:
/// two a time, five blocks' gap falls to just above the third, then the
/// first, then closes, an open each. The open's lines say how many it
/// reads and leaves, then what it did, neither a warning.
#[test]
fn a_budget_names_the_highest_first_and_leaves_the_rest_to_later_opens() {
    let blocks: Vec<Vec<(Op, B32)>> = (0..5).map(|_| rates()).collect();
    let (dir, st) = earlier("bf-budget", &blocks);
    let mut gaps = Vec::new();
    for _ in 0..3 {
        let (mut ix, _) = Index::open(&dir).unwrap();
        let mut said = Vec::new();
        backfill_after_open(&mut ix, &st, budget(2), |s| said.push(s)).unwrap();
        if gaps.is_empty() {
            use rebuild::OpenSaid;
            let done = Backfilled { blocks: 2, ratings: 2, left: 3, rewritten: true, ..Backfilled::default() };
            assert_eq!(said, vec![OpenSaid::Backfilling { blocks: 2, left: 3 }, OpenSaid::Backfilled(done)]);
            assert_eq!(said.iter().map(OpenSaid::warns).collect::<Vec<_>>(), [false, false]);
            let words = said[0].words();
            assert!(words.contains("in up to 2 blocks") && words.contains("at least 3 more blocks wait"), "{words}");
        }
        gaps.push(ix.ratings_received_from());
    }
    assert_eq!(gaps, vec![Some(4), Some(2), None]);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![5, 4, 3, 2, 1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rewrite whose move fails records nothing: the gap stays, the line
/// says why as a warning, and the logs still take blocks. The next open
/// names them.
#[test]
fn a_failed_move_records_nothing_and_leaves_the_gap() {
    let (dir, st) = earlier("bf-move", &[rates(), rates()]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.backfill_fault = Some(Fault::Move);
    let mut said = Vec::new();
    let done = backfill_after_open(&mut ix, &st, Budget::OPEN, |s| said.push(s)).unwrap();
    assert_eq!((done.rewritten, done.failed.as_deref()), (false, Some("a refused move")));
    assert!(said[1].warns() && said[1].words().contains("a refused move"), "{said:?}");
    assert_eq!((ix.ratings_received_from(), ratings_len(&dir)), (Some(3), 0));
    ix.kept(read_block(3, 2, 3, &[(nft_send(word(0xb1)), [0; 32])])).unwrap();
    drop(ix);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert!(ix.block(&b32(3)).is_some(), "kept after the failed move");
    assert_eq!(ix.ratings_due(), vec![b32(2), b32(1)]);
    backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![2, 1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The logs' open after the rewrite failing fails the backfill, and so the
/// index's open: nothing recorded, the index poisoned. The names are on
/// disk, so the next open reads the blocks, sets nothing, leaves extra.log
/// as it is and records them, as after a crash between the move and the
/// records.
#[test]
fn a_failed_reopen_fails_the_open_and_the_next_records_the_blocks() {
    let (dir, st) = earlier("bf-reopen", &[rates(), rates()]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.backfill_fault = Some(Fault::Reopen);
    assert!(matches!(backfill_ratings(&mut ix, &st, Budget::OPEN), Err(IndexError::Io(_))));
    assert!(ix.is_poisoned());
    drop(ix);
    assert_eq!(ratings_len(&dir), 0, "nothing recorded");
    let extra_log = std::fs::read(dir.join(disk::EXTRA)).unwrap();
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (Some(3), vec![2, 1]), "named, not recorded");
    let done = backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!(ix.extra_rewrites, 0, "extra.log not written again");
    assert_eq!(done, Backfilled { blocks: 2, ..Backfilled::default() });
    assert_eq!(std::fs::read(dir.join(disk::EXTRA)).unwrap(), extra_log, "the same bytes");
    assert_eq!(ix.ratings_received_from(), None);
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A record a later release wrote to extra.log, of a version this one
/// doesn't read, comes through the rewrite as it was: read again from the
/// log once its handles are closed. The block it is about is named all the
/// same.
#[test]
fn a_later_releases_extra_records_come_through_the_rewrite() {
    let (dir, st) = earlier("bf-later", &[rates()]);
    let mut later = vec![codec::KIND_EXTRA, codec::VERSION + 1];
    later.extend_from_slice(&b32(1));
    later.extend_from_slice(&[0x0b; 9]);
    let frame = disk::frame_for_test(&later);
    append(&dir.join(disk::EXTRA), &frame);
    let (mut ix, _) = Index::open(&dir).unwrap();
    let done = backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!((done.rewritten, ix.ratings_received_from()), (true, None));
    drop(ix);
    let bytes = std::fs::read(dir.join(disk::EXTRA)).unwrap();
    assert!(bytes.windows(frame.len()).any(|w| w == frame.as_slice()), "the later release's record kept");
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block open noted with no extra.log record is the refill's: the
/// backfill neither reads it nor writes it a record, not even an empty one,
/// which would hide the refill's, and its height keeps the gap open until
/// the store fills it again.
#[test]
fn a_block_with_no_extra_record_is_left_to_the_refill() {
    let dir = tempdir("bf-noted");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        let mut b = read_block(1, 0, 1, &rates());
        b.extra = old_record().into();
        ix.kept(b).unwrap();
        let mut b = read_block(2, 1, 2, &rates());
        b.extra = extra::BlockExtra::default().into();
        ix.kept(b).unwrap();
        ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    }
    std::fs::remove_file(dir.join(disk::RATINGS)).unwrap();
    let one = rates();
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!(rebuild::refill_named(&mut ix, &MemStore::new()).unwrap().skipped, 1, "the store lacks block 2");
    assert_eq!(ix.ratings_due(), vec![b32(1)]);
    assert_eq!(backfill_ratings(&mut ix, &store_with(&[(1, &one[..])]), Budget::OPEN).unwrap().blocks, 1);
    assert_eq!(ix.ratings_received_from(), Some(3), "block 2 still unnamed");
    drop(ix);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.named_missing(), vec![b32(2)], "no record written for it");
    rebuild::refill_named(&mut ix, &store_with(&[(2, &one[..])])).unwrap();
    assert_eq!(ix.ratings_received_from(), None);
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![2, 1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Open's compaction after the backfill keeps the names it wrote.
#[test]
fn a_compaction_after_the_backfill_keeps_the_names() {
    let (dir, st) = earlier("bf-compact", &[rates()]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    drop(ix);
    append(&dir.join(disk::EXTRA), &orphan_frames(disk::EXTRA_COMPACT_AT));
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(opened.extra_compacted);
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The logs opened again after the rewrite take the next blocks: a block
/// kept after the backfill, with held rows and who paid its fee, reads back
/// whole at the next open.
#[test]
fn the_logs_after_the_backfill_take_the_next_blocks() {
    let (dir, st) = earlier("bf-next", &[rates()]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    let x = extra::BlockExtra {
        held_known: true,
        txs: vec![extra::TxExtra {
            position: 0,
            closed: vec![b32(0xd7)],
            named: vec![word(0xb1)],
            fee_paid: Some(extra::FeePaid { mode: 2, sponsor: [0x5a; 20], allowance_id: None }),
            ..extra::TxExtra::default()
        }],
        returned: vec![b32(0xd5)],
        fee_payers_known: true,
        other_parts: Vec::new(),
    };
    let mut b = read_block(2, 1, 2, &[(nft_send(word(0xb1)), [0; 32])]);
    b.extra = x.clone().into();
    ix.kept(b).unwrap();
    ix.finalized(&[b32(2)], &[]).unwrap();
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(extra::BlockExtra::clone(&ix.block(&b32(2)).unwrap().extra), x);
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (None, vec![1]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A backfill that names no target leaves extra.log as it is: blocks whose
/// only rating rates a wave are read and recorded in ratings.log alone,
/// and the gap closes.
#[test]
fn a_backfill_that_names_nobody_leaves_extra_log_alone() {
    let waves = vec![(wave_rating(), RATER)];
    let (dir, st) = earlier("bf-nobody", &[waves.clone(), waves]);
    let extra_log = std::fs::read(dir.join(disk::EXTRA)).unwrap();
    let (mut ix, _) = Index::open(&dir).unwrap();
    let done = backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!(ix.extra_rewrites, 0, "extra.log not written again");
    assert_eq!(done, Backfilled { blocks: 2, ..Backfilled::default() });
    assert_eq!(ix.ratings_received_from(), None);
    drop(ix);
    assert_eq!(std::fs::read(dir.join(disk::EXTRA)).unwrap(), extra_log, "the same bytes");
    assert!(ratings_len(&dir) > 0, "the blocks recorded");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Why the backfill writes extra.log again rather than appending: open
/// takes a block's first record and passes over any later one, so a record
/// appended with the rating's target named is lost at the next open, which
/// finds the block due again.
#[test]
fn an_appended_record_is_lost_behind_the_blocks_first() {
    let (dir, _) = earlier("bf-first", &[rates()]);
    let named = extra::BlockExtra {
        txs: vec![extra::TxExtra { position: 0, named: vec![RATED], ..extra::TxExtra::default() }],
        ..old_record()
    };
    let appended = codec::Record::Extra { root: b32(1), extra: named };
    append(&dir.join(disk::EXTRA), &disk::frame_for_test(&codec::encode(&appended)));
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(extra::BlockExtra::clone(&ix.block(&b32(1)).unwrap().extra), old_record(), "the first record");
    assert_eq!((ix.ratings_due(), listed(&ix, &RATED)), (vec![b32(1)], Vec::new()));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An open's time budget: with each block read taking 2 s on the test's
/// clock, the 5 s of [`Budget::OPEN`] read three of five blocks (at 0, 2
/// and 4 s), highest first, and leave the other two for the next open.
#[test]
fn an_opens_five_seconds_read_what_fits_and_leave_the_rest() {
    let blocks: Vec<Vec<(Op, B32)>> = (0..5).map(|_| rates()).collect();
    let (dir, st) = earlier("bf-clock", &blocks);
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.backfill_per_block = Some(Duration::from_secs(2));
    let done = backfill_ratings(&mut ix, &st, Budget::OPEN).unwrap();
    assert_eq!(done, Backfilled { blocks: 3, ratings: 3, left: 2, rewritten: true, ..Backfilled::default() });
    assert_eq!((ix.ratings_received_from(), listed(&ix, &RATED)), (Some(3), vec![5, 4, 3]));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}
