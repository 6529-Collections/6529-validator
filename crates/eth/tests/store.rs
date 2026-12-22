//! The store: round trips, resumption, crash recovery, corruption, the
//! lock, and history bundles. Checked segments, boundaries and floor
//! records cannot be made outside the crate, so these tests commit
//! development-mode segments; the crate's own tests cover the rest
//! (`src/store.rs`), and `tests/scan_long.rs` commits checked segments
//! through the scanner.

mod common;

use common::tmp;
use eth::canonical::history_root;
use eth::history::{anchor_bundle, HistoryBundle, ProvenHistory};
use eth::store::{IngestedLog, MemorySink, Segment, SegmentMode, SegmentSink, Store};
use eth::Error;
use ethverify::{Address, Bytes, B256};
use std::io::Write;

fn h(n: u64) -> B256 {
    B256::from(ethverify::U256::from(n * 1_000_003 + 7))
}

fn log(block: u64, index: u64) -> IngestedLog {
    IngestedLog {
        block_number: block,
        block_hash: h(block),
        block_timestamp: 1_700_000_000 + 12 * block,
        tx_index: index / 3,
        tx_hash: B256::repeat_byte(index as u8),
        log_index: index,
        address: eth::contracts::MEMES.address,
        topics: vec![B256::repeat_byte(1), B256::repeat_byte(2)],
        data: Bytes::from(vec![index as u8; (index % 70) as usize]),
    }
}

fn segment(from: u64, to: u64, logs: Vec<IngestedLog>) -> Segment {
    Segment::unchecked((from, to), h(from - 1), (h(to), 1_700_000_000 + 12 * to), &eth::contracts::address_set(), logs)
        .unwrap()
}

#[test]
fn commits_survive_reopening() {
    let dir = tmp("store-reopen");
    {
        let mut s = Store::open(&dir).unwrap();
        assert!(s.last_commit().is_none());
        s.commit(segment(10, 19, vec![log(12, 0), log(12, 5), log(19, 1)])).unwrap();
        s.commit(segment(20, 29, vec![log(25, 0)])).unwrap();
    }
    let s = Store::open(&dir).unwrap();
    assert_eq!(s.commits().len(), 2);
    assert_eq!(s.last_commit().unwrap().to(), 29);
    assert_eq!(s.log_count(), 4);
    assert_eq!(s.logs(0, 100).unwrap(), vec![log(12, 0), log(12, 5), log(19, 1), log(25, 0)]);
    assert_eq!(s.logs(13, 24).unwrap(), vec![log(19, 1)]);
    assert_eq!(s.modes(10, 29), Some(vec![SegmentMode::UncheckedHistory]));
    assert_eq!(s.modes(5, 29), None);
    assert_eq!(s.checked_from(), None);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn segments_must_link() {
    let dir = tmp("store-link");
    let mut s = Store::open(&dir).unwrap();
    s.commit(segment(10, 19, vec![])).unwrap();
    // A gap.
    assert!(matches!(s.commit(segment(21, 30, vec![])), Err(Error::Store(_))));
    // The right number but another parent hash.
    let wrong = Segment::unchecked((20, 30), h(999), (h(30), 0), &eth::contracts::address_set(), vec![]).unwrap();
    assert!(matches!(s.commit(wrong), Err(Error::Store(_))));
    // A log outside the segment, logs out of order, a log of another
    // address: refused when the segment is made.
    let set = eth::contracts::address_set();
    assert!(Segment::unchecked((20, 30), h(19), (h(30), 0), &set, vec![log(31, 0)]).is_err());
    assert!(Segment::unchecked((20, 30), h(19), (h(30), 0), &set, vec![log(25, 2), log(25, 1)]).is_err());
    let mut foreign = log(25, 1);
    foreign.address = Address::repeat_byte(9);
    assert!(Segment::unchecked((20, 30), h(19), (h(30), 0), &set, vec![foreign]).is_err());
    s.commit(segment(20, 30, vec![log(25, 1), log(25, 2)])).unwrap();
    // The memory sink applies the same rules.
    let mut m = MemorySink::default();
    m.commit(segment(10, 19, vec![])).unwrap();
    assert!(m.commit(segment(21, 30, vec![])).is_err());
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 3: one process at a time.
#[test]
fn a_store_open_elsewhere_is_refused() {
    let dir = tmp("store-lock");
    let first = Store::open(&dir).unwrap();
    let err = Store::open(&dir).err().expect("the second open is refused");
    assert!(matches!(&err, Error::Store(m) if m.contains("open in another process")), "{err}");
    drop(first);
    // Released with the store.
    Store::open(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_torn_tail_is_truncated() {
    let dir = tmp("store-torn");
    {
        let mut s = Store::open(&dir).unwrap();
        s.commit(segment(10, 19, vec![log(15, 0)])).unwrap();
    }
    let file = dir.join("ingest.log");
    let committed = std::fs::metadata(&file).unwrap().len();
    // A crash mid-write: half a record after the commit.
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
        f.write_all(&[200, 0, 0, 0, 1, 2, 3]).unwrap();
    }
    let s = Store::open(&dir).unwrap();
    assert_eq!(s.commits().len(), 1);
    assert_eq!(std::fs::metadata(&file).unwrap().len(), committed);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn records_after_the_last_commit_are_dropped() {
    let dir = tmp("store-uncommitted");
    let file = dir.join("ingest.log");
    {
        let mut s = Store::open(&dir).unwrap();
        s.commit(segment(10, 19, vec![log(15, 0)])).unwrap();
        s.commit(segment(20, 29, vec![log(25, 0)])).unwrap();
    }
    // Simulate a crash before the second commit record was written: cut
    // the file inside the second segment, after its log record.
    let pointer = dir.join("ingest.commit");
    let full = std::fs::read(&file).unwrap();
    let first_end = {
        // The length of the first segment alone, from another store.
        let d2 = tmp("store-uncommitted-ref");
        let mut s2 = Store::open(&d2).unwrap();
        s2.commit(segment(10, 19, vec![log(15, 0)])).unwrap();
        let n = std::fs::metadata(d2.join("ingest.log")).unwrap().len();
        drop(s2);
        let _ = std::fs::remove_dir_all(&d2);
        n as usize
    };
    // Keep the first segment and the second's log record (no commit).
    let log_record = 4 + 1 + 8 + 32 + 8 + 8 + 32 + 8 + 20 + 1 + 64 + 4 + 8;
    std::fs::write(&file, &full[..first_end + log_record]).unwrap();
    // The pointer says only the first segment was committed.
    std::fs::remove_file(&pointer).unwrap();
    let s = Store::open(&dir).unwrap();
    assert_eq!(s.commits().len(), 1);
    assert_eq!(s.log_count(), 1);
    assert_eq!(s.logs(0, 100).unwrap(), vec![log(15, 0)]);
    assert_eq!(std::fs::metadata(&file).unwrap().len() as usize, first_end);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn corruption_inside_the_committed_length_is_refused() {
    let dir = tmp("store-corrupt");
    {
        let mut s = Store::open(&dir).unwrap();
        s.commit(segment(10, 19, vec![log(15, 0), log(16, 1)])).unwrap();
        s.commit(segment(20, 29, vec![log(25, 0)])).unwrap();
    }
    let file = dir.join("ingest.log");
    let mut bytes = std::fs::read(&file).unwrap();
    // Flip one bit inside the first log record's payload.
    bytes[8 + 4 + 10] ^= 1;
    std::fs::write(&file, &bytes).unwrap();
    assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_foreign_or_older_file_is_refused() {
    let dir = tmp("store-foreign");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ingest.log"), b"not a store at all").unwrap();
    assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
    // A store of the first format (no address set, schedule or anchor
    // kind in its commits) is named as such.
    std::fs::write(dir.join("ingest.log"), b"6529ETH\x01").unwrap();
    let err = Store::open(&dir).err().unwrap();
    assert!(err.to_string().contains("format 1"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_shorter_than_its_pointer_is_refused() {
    let dir = tmp("store-short");
    {
        let mut s = Store::open(&dir).unwrap();
        s.commit(segment(10, 19, vec![log(15, 0)])).unwrap();
        s.commit(segment(20, 29, vec![log(25, 0)])).unwrap();
    }
    let file = dir.join("ingest.log");
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes[..bytes.len() - 20]).unwrap();
    assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 14: the store's history commitment is P53 §4.6's over its logs.
#[test]
fn the_history_commitment_covers_every_stored_log_through_a_block() {
    let start = eth::contracts::HISTORY_START;
    let dir = tmp("store-history");
    let mut s = Store::open(&dir).unwrap();
    s.commit(segment(start, start + 9, vec![log(start + 1, 0), log(start + 5, 3)])).unwrap();
    s.commit(segment(start + 10, start + 19, vec![log(start + 12, 0)])).unwrap();
    let all = s.logs(0, start + 19).unwrap();
    assert_eq!(s.history_commitment(start + 19).unwrap(), history_root(&all).unwrap());
    assert_eq!(s.history_commitment(start + 11).unwrap(), history_root(&all[..2]).unwrap());
    assert_eq!(s.history_commitment(start + 19).unwrap().count, 3);
    // Not beyond what the store holds.
    assert!(s.history_commitment(start + 20).is_err());
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 15: a bundle is accepted into a store only if its leaves hash
/// to the given historyRoot and historyCount; the store then starts with a
/// proof-anchored segment.
#[test]
fn an_anchored_bundle_starts_a_store() {
    let start = eth::contracts::HISTORY_START;
    let logs = vec![log(start + 1, 0), log(start + 5, 3), log(start + 12, 0)];
    let bundle = HistoryBundle {
        start,
        start_parent_hash: h(start - 1),
        through: start + 19,
        through_hash: h(start + 19),
        through_timestamp: 1_700_000_000 + 12 * (start + 19),
        logs: logs.clone(),
    };
    // Through bytes, as a peer would send it.
    let received = HistoryBundle::decode(&bundle.encode()).unwrap();
    let proven = ProvenHistory {
        cut_number: start + 19,
        cut_hash: h(start + 19),
        cut_timestamp: bundle.through_timestamp,
        history: history_root(&logs).unwrap(),
    };
    let anchored = anchor_bundle(received, &proven).unwrap();
    let dir = tmp("store-bundle");
    let mut s = Store::open(&dir).unwrap();
    s.import_bundle(anchored.clone()).unwrap();
    assert_eq!(s.commits()[0].mode(), SegmentMode::ProofAnchored);
    assert_eq!(s.history_commitment(start + 19).unwrap(), proven.history);
    // Only into an empty store.
    assert!(s.import_bundle(anchored).is_err());
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
    // A bundle missing a log is refused before it reaches a store.
    let mut short = bundle;
    short.logs.pop();
    assert!(anchor_bundle(short, &proven).is_err());
}

/// Finding 3, with a real failure of the file system: the commit pointer
/// cannot be written (its temporary file's path is taken by a directory)
/// after the segment's records reached the disk. The write is rolled back,
/// so the retry writes the segment once and the store reopens.
#[test]
fn a_failed_pointer_write_is_rolled_back() {
    let dir = tmp("store-pointer-failure");
    let blocker = dir.join("ingest.commit.tmp");
    {
        let mut s = Store::open(&dir).unwrap();
        s.commit(segment(10, 19, vec![log(15, 0)])).unwrap();
        std::fs::create_dir_all(&blocker).unwrap();
        assert!(matches!(s.commit(segment(20, 29, vec![log(25, 0)])), Err(Error::Store(_))));
        assert_eq!(s.commits().len(), 1);
        std::fs::remove_dir_all(&blocker).unwrap();
        s.commit(segment(20, 29, vec![log(25, 0)])).unwrap();
    }
    let s = Store::open(&dir).unwrap();
    assert_eq!((s.commits().len(), s.log_count()), (2, 2));
    assert_eq!(s.logs(0, 100).unwrap(), vec![log(15, 0), log(25, 0)]);
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
