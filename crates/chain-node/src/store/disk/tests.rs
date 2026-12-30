//! The disk store: the contract, a reopen of everything, a crash at each
//! write point, damage, the index's rebuild and the lock.
//!
//! A crash is a write the test kills at a named point (`Crash`), the files
//! left as a process dying there leaves them; the test then drops the store
//! and opens the folder again. Each crash must leave what the store held
//! before the write or what it holds after, whole, and open must say what
//! it repaired.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chain_block::frame::Beside;
use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::{Lists, TdhLeaf};
use chain_state::state::{Diff, StateView};
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::B32;

use super::{Crash, DiskStore, LOG_HEADER};
use crate::sm::forkchoice::{Mark, Saved};
use crate::store::{
    contract, AnchorRecord, Blob, BlockRecord, Finalized, InvalidRecord, Known, Log, OpenReport, Store, StoreError,
    TdhChunk, TdhList,
};

static N: AtomicU64 = AtomicU64::new(0);

/// A fresh folder of its own.
fn folder(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "chain-node-disk-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&d);
    d
}

fn open(d: &Path) -> DiskStore {
    DiskStore::open(d).unwrap()
}

fn root(n: u8) -> B32 {
    [n; 32]
}

/// A block of `day` at `slot`, its Beside grown so its frontiers aren't
/// empty.
fn record(n: u8, parent: u8, slot: u64, height: u64, day: u32) -> BlockRecord {
    let mut beside = Beside::new();
    for i in 0..height {
        beside.history.push([i as u8; 32]);
    }
    beside.tdh_export.push([day as u8; 32]);
    beside.tdh_export_hash = [n; 32];
    BlockRecord { root: root(n), parent: root(parent), slot, height, day, beside }
}

fn bytes_of(n: u8) -> Vec<u8> {
    vec![n; 40 + n as usize]
}

fn invalid(n: u8, day: u32) -> InvalidRecord {
    InvalidRecord { root: root(n), parent: root(1), slot: 5, day, reject: None }
}

fn entry(n: u8) -> RosterEntry {
    RosterEntry {
        key_id: [n; 32],
        pubkey: [n; 48],
        account: [n; 32],
        weight: n.into(),
        first: n.is_multiple_of(2),
        active: true,
    }
}

fn lists(n: u8) -> Lists {
    Lists {
        leaves: vec![TdhLeaf { wallet: [n; 20], cid: [n; 32], identity_tdh: 7, wallet_tdh: 7, wallet_count: 1 }],
        ..Lists::default()
    }
}

fn saved(t: u64, marks: Option<Vec<(B32, Mark)>>) -> Saved {
    let cp = ChainCheckpoint { epoch: t, root: root(1) };
    Saved { justified: cp, finalized: cp, unrealized_justified: cp, unrealized_finalized: cp, time_ms: t, marks }
}

fn diff(n: u8) -> Diff {
    let mut d = Diff::new();
    d.insert(vec![0x0C, 0x01, 7], Some(vec![0x0C, 0x01, 0, n]));
    d
}

/// Everything the store answers, for the roots the tests use.
#[derive(Debug, PartialEq, Eq)]
struct Picture {
    anchor: Option<AnchorRecord>,
    known: BTreeMap<B32, Known>,
    bytes: BTreeMap<B32, Vec<u8>>,
    besides: BTreeMap<B32, Beside>,
    above: Vec<B32>,
    sealed: Vec<u32>,
    finalized: Option<Finalized>,
    state: Option<Vec<u8>>,
    rosters: Vec<((u32, B32), Vec<RosterEntry>)>,
    tdh: Vec<((u32, B32), Lists)>,
    retired: Vec<((u32, B32), Lists)>,
    certs: Vec<(u64, Vec<u8>)>,
    saved: Option<Saved>,
    blobs: Vec<(Blob, Vec<u8>)>,
    logs: Vec<(Log, Vec<Vec<u8>>)>,
}

fn picture(s: &DiskStore) -> Picture {
    let mut known = BTreeMap::new();
    let mut bytes = BTreeMap::new();
    let mut besides = BTreeMap::new();
    for n in 0..=40u8 {
        if let Some(k) = s.known(&root(n)) {
            known.insert(root(n), k);
        }
        if let Some(b) = s.block_bytes(&root(n)).unwrap() {
            bytes.insert(root(n), b);
        }
        if let Some(b) = s.beside(&root(n)).unwrap() {
            besides.insert(root(n), b);
        }
    }
    Picture {
        anchor: s.anchor(),
        known,
        bytes,
        besides,
        above: s.valid_above(0).iter().map(|r| r.root).collect(),
        sealed: (0..20).filter(|d| s.is_sealed(*d)).collect(),
        finalized: s.finalized(),
        state: s.finalized_state().get(&[0x0C, 0x01, 7]).unwrap(),
        rosters: s.rosters().into_iter().map(|k| (k, s.roster(k.0, &k.1).unwrap().to_vec())).collect(),
        tdh: s.tdh_days().into_iter().map(|k| (k, s.tdh(k.0, &k.1).unwrap().clone())).collect(),
        retired: s
            .tdh_kept()
            .into_iter()
            .filter(|k| s.tdh(k.0, &k.1).is_none())
            .map(|k| (k, s.tdh_read(k.0, &k.1).unwrap().unwrap()))
            .collect(),
        certs: s.certs().into_iter().map(|e| (e, s.cert(e).unwrap())).collect(),
        saved: s.saved(),
        blobs: s.blobs().into_iter().map(|b| (b, s.blob(b).unwrap().unwrap())).collect(),
        logs: s.logs().into_iter().map(|l| (l, s.read_log(l).unwrap().records)).collect(),
    }
}

/// A store holding some of everything: the anchor, block 2 and a sibling
/// of block 2 on day 9, sealed, a block and an invalid root on day 10, the
/// state committed to block 2, a roster list, a TDH day's lists and another
/// day's retired, a certificate, fork choice's file with marks, two blobs
/// and a log.
fn filled(s: &mut DiskStore) {
    s.put_anchor(AnchorRecord { chain_activation_id: root(30), root: root(1), genesis_files_root: root(31) }).unwrap();
    s.put_block(&record(1, 0, 0, 0, 9), &bytes_of(1)).unwrap();
    s.put_block(&record(2, 1, 3, 1, 9), &bytes_of(2)).unwrap();
    s.put_block(&record(14, 1, 4, 1, 9), &bytes_of(14)).unwrap();
    s.commit_finalized(&root(1), 0, &diff(0)).unwrap();
    s.commit_finalized(&root(2), 1, &diff(1)).unwrap();
    s.seal(9).unwrap();
    s.put_block(&record(3, 2, 5, 2, 10), &bytes_of(3)).unwrap();
    s.put_invalid(&invalid(4, 10)).unwrap();
    s.put_roster(10, &root(5), &[entry(1), entry(2)]).unwrap();
    s.put_tdh(9, &root(6), &lists(3)).unwrap();
    s.put_tdh(8, &root(9), &contract::chunked_lists()).unwrap();
    s.retire_tdh(8, &root(9)).unwrap();
    s.put_cert(2, b"cert").unwrap();
    s.put_saved(&saved(1, Some(vec![(root(7), Mark::Chain)]))).unwrap();
    s.put_saved(&saved(2, None)).unwrap();
    s.put_blob(Blob::Holding, b"holding").unwrap();
    s.put_blob(Blob::Bundle(root(8)), b"bundle").unwrap();
    s.append(Log::Votes(10), b"v1").unwrap();
    s.append(Log::Votes(10), b"v2").unwrap();
}

fn report_is_clean(r: &OpenReport) -> bool {
    *r == OpenReport::default()
}

#[test]
fn the_disk_store_keeps_the_contract() {
    let mut dirs = Vec::new();
    contract::all(&mut || {
        let d = folder("contract");
        dirs.push(d.clone());
        open(&d)
    });
    for d in dirs {
        let _ = fs::remove_dir_all(d);
    }
}

/// A block an older release marked for header field 2 alone (a rule
/// version its schedule lacked), stored valid by this one: the valid record
/// holds after a reopen through the index, and after one that rebuilds the
/// index from the segments, where both records are.
#[test]
fn a_valid_block_over_a_rule_version_verdict_holds_after_reopens() {
    let d = folder("rule-version");
    let mut s = open(&d);
    let rv = InvalidRecord { reject: chain_block::validity::Invalid::RuleVersion.reject(), ..invalid(4, 10) };
    s.put_invalid(&rv).unwrap();
    s.put_block(&record(4, 1, 5, 2, 10), &bytes_of(4)).unwrap();
    drop(s);
    let valid = |s: &DiskStore| matches!(s.known(&root(4)), Some(Known::Valid(i)) if i.slot == 5);
    let s = open(&d);
    assert!(report_is_clean(s.opened()), "{:?}", s.opened());
    assert!(valid(&s), "through the index");
    assert_eq!(s.block_bytes(&root(4)).unwrap(), Some(bytes_of(4)));
    let size = bytes_of(4).len();
    assert_eq!(s.bounded_block(&root(4), size - 1).unwrap(), None);
    assert_eq!(s.bounded_block(&root(4), size).unwrap(), Some(bytes_of(4)));
    drop(s);
    fs::remove_file(d.join("blocks/index.log")).unwrap();
    let s = open(&d);
    assert!(valid(&s), "rebuilt from the segments");
    assert_eq!(s.bounded_block(&root(4), size).unwrap(), Some(bytes_of(4)));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn everything_comes_back_after_a_reopen() {
    // Every write that returned is durable: a reopen answers as the store
    // did, with nothing to repair.
    let d = folder("reopen");
    let mut s = open(&d);
    filled(&mut s);
    let before = picture(&s);
    assert_eq!(before.saved.as_ref().unwrap().marks, Some(vec![(root(7), Mark::Chain)]), "merged");
    drop(s);
    let s = open(&d);
    assert!(report_is_clean(s.opened()), "{:?}", s.opened());
    assert_eq!(picture(&s), before);
    assert!(s.is_sealed(9) && !s.is_sealed(10));
    s.scrub(9).unwrap();
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_blocks_beside_leaves_memory_at_finalization_and_comes_back_from_disk() {
    // Only the finalized block and those at or above its height keep their
    // Beside in memory; an older block's is read from its record, the same
    // bytes, before and after a reopen.
    let d = folder("beside");
    let mut s = open(&d);
    filled(&mut s);
    let (anchor, b2, b3) = (record(1, 0, 0, 0, 9), record(2, 1, 3, 1, 9), record(3, 2, 5, 2, 10));
    assert_eq!(s.finalized(), Some(Finalized { height: 1, root: root(2) }));
    let in_memory: Vec<B32> = s.besides.keys().map(|(_, r)| *r).collect();
    assert_eq!(in_memory, [root(2), root(14), root(3)], "height 1 and up, by (height, root)");
    for r in [&anchor, &b2, &b3] {
        assert_eq!(s.beside(&r.root).unwrap(), Some(r.beside.clone()), "{:?}", r.root);
    }
    s.commit_finalized(&root(3), 2, &diff(2)).unwrap();
    let in_memory: Vec<B32> = s.besides.keys().map(|(_, r)| *r).collect();
    assert_eq!(in_memory, [root(3)]);
    for r in [&anchor, &b2, &b3, &record(14, 1, 4, 1, 9)] {
        assert_eq!(s.beside(&r.root).unwrap(), Some(r.beside.clone()), "{:?}", r.root);
        assert_eq!(s.known(&r.root), Some(Known::Valid(r.info())));
    }
    drop(s);
    let s = open(&d);
    let in_memory: Vec<B32> = s.besides.keys().map(|(_, r)| *r).collect();
    assert_eq!(in_memory, [root(3)], "a reopen keeps the same");
    for r in [&anchor, &b2, &b3] {
        assert_eq!(s.beside(&r.root).unwrap(), Some(r.beside.clone()), "{:?}", r.root);
    }
    assert_eq!(s.beside(&root(4)).unwrap(), None, "an invalid root has none");
    drop(s);
    // A record below the finalized height, damaged in its sealed day: its
    // Beside is refused, as its bytes are.
    flip(&d, "blocks/9.seg", LOG_HEADER + 20);
    let s = open(&d);
    assert!(matches!(s.beside(&root(1)), Err(StoreError::Damaged { .. })));
    assert!(matches!(s.block_bytes(&root(1)), Err(StoreError::Damaged { .. })));
    assert_eq!(s.known(&root(1)), Some(Known::Valid(anchor.info())));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_second_engine_on_the_folder_is_refused() {
    let d = folder("lock");
    let s = open(&d);
    assert!(matches!(DiskStore::open(&d), Err(StoreError::Locked)));
    drop(s);
    drop(open(&d));
    let _ = fs::remove_dir_all(&d);
}

/// A filled store's folder, closed, which each case copies: filling
/// syncs every write, and a case per byte would fill thousands.
struct Template {
    dir: PathBuf,
    before: Picture,
}

type Write<'a> = &'a dyn Fn(&mut DiskStore) -> Result<(), StoreError>;

impl Template {
    fn new(name: &str) -> Template {
        let dir = folder(name);
        let mut s = open(&dir);
        filled(&mut s);
        let before = picture(&s);
        drop(s);
        Template { dir, before }
    }

    /// A copy of the template's folder.
    fn copy(&self) -> PathBuf {
        let d = folder("copy");
        copy_dir(&self.dir, &d);
        d
    }

    /// What the store holds after `write` done whole, reopened.
    fn after(&self, write: Write<'_>) -> Picture {
        let d = self.copy();
        let mut s = open(&d);
        write(&mut s).unwrap();
        drop(s);
        let p = picture(&open(&d));
        let _ = fs::remove_dir_all(&d);
        p
    }

    /// `write` killed at `crash`, then the folder opened again: what the
    /// store holds and what open repaired.
    fn crashed(&self, crash: Crash, write: Write<'_>) -> (Picture, OpenReport) {
        let d = self.copy();
        let mut s = open(&d);
        s.crash = Some(crash);
        let r = write(&mut s);
        assert!(s.crash.is_none(), "the write never reached {crash:?}");
        // The index is a cache: a write killed in its append has returned
        // nothing yet, and one killed before it is durable already.
        assert!(r.is_err() || matches!(crash, Crash::BeforeIndex | Crash::IndexTorn(_)), "{crash:?}: {r:?}");
        drop(s);
        let s = open(&d);
        let got = (picture(&s), s.opened().clone());
        drop(s);
        let _ = fs::remove_dir_all(&d);
        got
    }
}

impl Drop for Template {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(e.file_name()));
        } else {
            fs::copy(&p, to.join(e.file_name())).unwrap();
        }
    }
}

/// Where a torn append of `total` framed bytes is cut in the tests: every
/// byte of the record's marker and length, then every 13th byte, then the
/// last three. `file`'s own tests cut a log at every byte.
fn cut_points(total: usize) -> Vec<usize> {
    let mut v: Vec<usize> =
        (0..12.min(total)).chain((12..total).step_by(13)).chain(total.saturating_sub(3)..total).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// The bytes open cut from `file`.
fn cut_of(r: &OpenReport, file: &str) -> u64 {
    r.cut.iter().filter(|(f, _)| f == file).map(|(_, b)| *b).sum()
}

#[test]
fn a_torn_block_append_is_cut() {
    // A crash inside a block's segment append, across the bytes it could
    // reach: the block is gone whole and the torn bytes are cut.
    let t = Template::new("seg-torn");
    let rec = record(11, 3, 6, 3, 10);
    let w = |s: &mut DiskStore| s.put_block(&rec, &bytes_of(11));
    let len = super::codec::Seg::Valid { record: rec.clone(), bytes: bytes_of(11) }.encode().len();
    for n in cut_points(super::file::RECORD_FRAMING + len) {
        let (got, report) = t.crashed(Crash::SegmentTorn(n), &w);
        assert_eq!(got, t.before, "{n}");
        assert_eq!(cut_of(&report, "blocks/10.seg"), n as u64, "{n}");
    }
}

#[test]
fn a_block_whose_index_entry_never_came_is_indexed_at_open() {
    // The segment append is the commit point: a crash before the index
    // entry leaves the block, which open puts in the index.
    let t = Template::new("before-index");
    let rec = record(11, 3, 6, 3, 10);
    let w = |s: &mut DiskStore| s.put_block(&rec, &bytes_of(11));
    let (got, report) = t.crashed(Crash::BeforeIndex, &w);
    assert_eq!(got, t.after(&w));
    assert!(report.cut.is_empty() && !report.index_rebuilt, "{report:?}");
    // The same for an invalid root.
    let w = |s: &mut DiskStore| s.put_invalid(&invalid(12, 10));
    assert_eq!(t.crashed(Crash::BeforeIndex, &w).0, t.after(&w));
}

#[test]
fn a_torn_index_entry_is_cut_and_the_block_kept() {
    let t = Template::new("index-torn");
    let rec = record(11, 3, 6, 3, 10);
    let w = |s: &mut DiskStore| s.put_block(&rec, &bytes_of(11));
    let after = t.after(&w);
    let e = super::codec::Entry::Valid { offset: 0, end: 0, info: rec.info() }.encode();
    for n in cut_points(super::file::RECORD_FRAMING + e.len()) {
        let (got, report) = t.crashed(Crash::IndexTorn(n), &w);
        assert_eq!(got, after, "{n}");
        assert_eq!(cut_of(&report, "blocks/index.log"), n as u64, "{n}");
    }
}

#[test]
fn a_day_sealed_after_a_lost_index_entry_is_read_again() {
    // A block's index entry lost, then its day sealed: the index's entries
    // don't reach the seal, so open reads that day again in full.
    let d = folder("seal-behind");
    let mut s = open(&d);
    filled(&mut s);
    s.crash = Some(Crash::BeforeIndex);
    s.put_block(&record(11, 3, 6, 3, 10), &bytes_of(11)).unwrap();
    s.seal(10).unwrap();
    let want = picture(&s);
    drop(s);
    let s = open(&d);
    assert_eq!(picture(&s), want);
    assert!(s.opened().damaged_days.is_empty());
    s.scrub(10).unwrap();
    drop(s);
    // The day's entry is in the index now: the next open finds it there.
    let s = open(&d);
    assert!(report_is_clean(s.opened()), "{:?}", s.opened());
    assert_eq!(picture(&s), want);
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_torn_seal_leaves_the_day_unsealed() {
    // A crash inside the seal's append: the day is checked in full at the
    // next open, unsealed, and takes blocks until sealed again.
    let t = Template::new("seal-torn");
    let w = |s: &mut DiskStore| s.seal(10);
    for n in cut_points(super::file::RECORD_FRAMING + super::codec::SEAL_PAYLOAD) {
        let (got, report) = t.crashed(Crash::SegmentTorn(n), &w);
        assert_eq!(got, t.before, "{n}");
        assert_eq!(cut_of(&report, "blocks/10.seg"), n as u64, "{n}");
    }
    // A seal whose index entry never came is found last in its segment.
    let (got, _) = t.crashed(Crash::BeforeIndex, &w);
    assert_eq!(got, t.after(&w));
    assert!(got.sealed.contains(&10));
}

#[test]
fn a_commit_killed_after_its_intent_keeps_the_parent() {
    // finalized.bin is written before the state store's commit: a crash
    // between leaves both at the parent's, and the commit can run again.
    let d = folder("intent");
    let mut s = open(&d);
    filled(&mut s);
    s.crash = Some(Crash::AfterIntent);
    assert!(s.commit_finalized(&root(3), 2, &diff(2)).is_err());
    drop(s);
    let mut s = open(&d);
    assert_eq!(s.finalized(), Some(Finalized { height: 1, root: root(2) }));
    assert_eq!(s.finalized_state().get(&[0x0C, 0x01, 7]).unwrap(), Some(vec![0x0C, 0x01, 0, 1]));
    s.commit_finalized(&root(3), 2, &diff(2)).unwrap();
    drop(s);
    let s = open(&d);
    assert_eq!(s.finalized(), Some(Finalized { height: 2, root: root(3) }));
    assert_eq!(s.finalized_state().get(&[0x0C, 0x01, 7]).unwrap(), Some(vec![0x0C, 0x01, 0, 2]));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_torn_file_write_leaves_the_old_file() {
    // Every checked file: a crash while its temporary file is written
    // leaves the old one, and open removes the temporary file.
    type W = fn(&mut DiskStore) -> Result<(), StoreError>;
    let writes: [(&str, W); 8] = [
        ("roster", |s| s.put_roster(11, &root(20), &[entry(3)])),
        ("tdh", |s| s.put_tdh(11, &root(21), &lists(4))),
        ("retire", |s| s.retire_tdh(9, &root(6)).map(|_| ())),
        ("cert", |s| s.put_cert(3, b"three")),
        ("saved", |s| s.put_saved(&saved(3, None))),
        ("blob", |s| s.put_blob(Blob::Holding, b"newer")),
        ("bundle", |s| s.put_blob(Blob::Bundle(root(22)), b"new bundle")),
        ("intent", |s| s.commit_finalized(&root(3), 2, &diff(2))),
    ];
    let t = Template::new("checked-torn");
    for (name, w) in writes {
        for n in [0, 1, 9, 10, 40] {
            let (got, report) = t.crashed(Crash::CheckedTorn(n), &w);
            assert_eq!(got, t.before, "{name} {n}");
            assert_eq!(report.removed.len(), 1, "{name} {n}: {:?}", report.removed);
        }
    }
    // The anchor, on a new store.
    let d = folder("anchor-torn");
    let mut s = open(&d);
    s.crash = Some(Crash::CheckedTorn(20));
    let a = AnchorRecord { chain_activation_id: root(1), root: root(2), genesis_files_root: root(3) };
    assert!(s.put_anchor(a).is_err());
    drop(s);
    let s = open(&d);
    assert_eq!((s.anchor(), s.opened().removed.len()), (None, 1));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn fork_choices_file_and_its_marks_change_together() {
    // A write with new marks writes the marks file, then saved.bin: a
    // crash between keeps the old pair, and open removes the new marks
    // file, which nothing names.
    let t = Template::new("marks");
    let w = |s: &mut DiskStore| s.put_saved(&saved(5, Some(vec![(root(9), Mark::Network(4))])));
    let (got, report) = t.crashed(Crash::AfterMarks, &w);
    assert_eq!(got, t.before);
    assert_eq!(report.removed.len(), 1, "{:?}", report.removed);
    assert_eq!(t.crashed(Crash::CheckedTorn(30), &w).0, t.before);
    // Whole, the new marks are read back, and the old marks file is gone.
    let d = t.copy();
    let mut s = open(&d);
    w(&mut s).unwrap();
    drop(s);
    let s = open(&d);
    assert!(report_is_clean(s.opened()), "{:?}", s.opened());
    assert_eq!(s.saved().unwrap().marks, Some(vec![(root(9), Mark::Network(4))]));
    assert_eq!(fs::read_dir(d.join("forkchoice")).unwrap().count(), 2, "saved.bin and one marks file");
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_delete_killed_after_its_move_is_gone() {
    type W = fn(&mut DiskStore) -> Result<(), StoreError>;
    let writes: [(&str, W); 4] = [
        ("drop-roster", |s| s.drop_roster(10, &root(5))),
        ("drop-tdh", |s| s.drop_tdh(9, &root(6))),
        ("delete-blob", |s| s.delete_blob(Blob::Bundle(root(8)))),
        ("delete-log", |s| s.delete_log(Log::Votes(10))),
    ];
    let t = Template::new("delete");
    for (name, w) in writes {
        let (got, report) = t.crashed(Crash::DeleteMoved, &w);
        assert_eq!(got, t.after(&w), "{name}");
        assert_eq!(report.removed.len(), 1, "{name}");
    }
    // A retired day: its log goes first, so the crash leaves its marker
    // naming no log, which open removes with the moved log.
    let w = |s: &mut DiskStore| s.drop_tdh(8, &root(9));
    let (got, report) = t.crashed(Crash::DeleteMoved, &w);
    assert_eq!(got, t.after(&w));
    let marker = format!("lists/tdh/8-{}.retired", "09".repeat(32));
    assert_eq!(report.removed.len(), 2, "{:?}", report.removed);
    assert!(report.removed.contains(&marker), "{:?}", report.removed);
}

#[test]
fn a_torn_log_append_is_cut() {
    let t = Template::new("log-torn");
    let w = |s: &mut DiskStore| s.append(Log::Votes(10), b"v3");
    for n in cut_points(super::file::RECORD_FRAMING + 2) {
        let (got, report) = t.crashed(Crash::LogTorn(n), &w);
        assert_eq!(got, t.before, "{n}");
        assert_eq!(cut_of(&report, "evidence/votes/10.log"), n as u64, "{n}");
    }
}

/// Flips one byte of `file` under the store at `at`.
fn flip(d: &Path, file: &str, at: usize) {
    let p = d.join(file);
    let mut b = fs::read(&p).unwrap();
    b[at] ^= 0x40;
    fs::write(&p, b).unwrap();
}

fn damaged_file(r: Result<DiskStore, StoreError>) -> String {
    match r {
        Err(StoreError::Damaged { file, .. }) => file,
        Err(e) => panic!("{e}"),
        Ok(_) => panic!("opened"),
    }
}

#[test]
fn damage_above_finality_fails_the_open() {
    // Day 10 holds blocks above the finalized one and is not sealed: a
    // byte changed in a record with a good one after it is damage.
    let d = folder("damage-unsealed");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    flip(&d, "blocks/10.seg", LOG_HEADER + 20);
    assert_eq!(damaged_file(DiskStore::open(&d)), "blocks/10.seg");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn damage_in_a_sealed_day_is_refused_on_read_and_never_fails_the_open() {
    let d = folder("damage-sealed");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    // A byte of the sibling's bytes, the last block of sealed day 9.
    let len = fs::read(d.join("blocks/9.seg")).unwrap().len();
    flip(&d, "blocks/9.seg", len - 100);
    let s = open(&d);
    assert!(s.opened().damaged_days.is_empty(), "the seal still holds its length");
    assert!(matches!(s.block_bytes(&root(14)), Err(StoreError::Damaged { .. })));
    assert_eq!(s.block_bytes(&root(2)).unwrap(), Some(bytes_of(2)), "the day's other blocks");
    assert!(matches!(s.scrub(9), Err(StoreError::Damaged { .. })));
    assert_eq!(s.known(&root(14)), Some(Known::Valid(record(14, 1, 4, 1, 9).info())), "its record is held");
    // Its day is sealed, so open read no Beside of it into memory: it comes
    // from the damaged record, and is refused.
    assert!(matches!(s.beside(&root(14)), Err(StoreError::Damaged { .. })));
    assert_eq!(s.beside(&root(2)).unwrap(), Some(record(2, 1, 3, 1, 9).beside), "the finalized block's");
    drop(s);
    // A sealed day cut short: listed at open, its reads refused.
    let p = d.join("blocks/9.seg");
    let b = fs::read(&p).unwrap();
    fs::write(&p, &b[..b.len() - 30]).unwrap();
    let mut s = open(&d);
    assert_eq!(s.opened().damaged_days, [9]);
    assert!(matches!(s.block_bytes(&root(2)), Err(StoreError::Damaged { .. })));
    assert!(matches!(s.scrub(9), Err(StoreError::Damaged { .. })));
    assert!(matches!(s.put_block(&record(13, 1, 4, 1, 9), b"x"), Err(StoreError::Sealed(9))));
    drop(s);
    // Lost whole: the same.
    fs::remove_file(&p).unwrap();
    let s = open(&d);
    assert_eq!(s.opened().damaged_days, [9]);
    assert!(matches!(s.block_bytes(&root(1)), Err(StoreError::Damaged { .. })));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_lost_or_damaged_index_is_rebuilt_from_the_segments() {
    let d = folder("index");
    let mut s = open(&d);
    filled(&mut s);
    let want = picture(&s);
    drop(s);
    for how in ["lost", "damaged", "another file"] {
        let p = d.join("blocks/index.log");
        match how {
            "lost" => fs::remove_file(&p).unwrap(),
            "damaged" => flip(&d, "blocks/index.log", LOG_HEADER + 9),
            _ => fs::write(&p, vec![7u8; 200]).unwrap(),
        }
        let s = open(&d);
        assert!(s.opened().index_rebuilt, "{how}");
        assert_eq!(picture(&s), want, "{how}");
        drop(s);
        let s = open(&d);
        assert!(report_is_clean(s.opened()), "{how}: {:?}", s.opened());
        drop(s);
    }
    // Lost, with a sealed day damaged: the rebuild lists the day.
    fs::remove_file(d.join("blocks/index.log")).unwrap();
    let len = fs::read(d.join("blocks/9.seg")).unwrap().len();
    flip(&d, "blocks/9.seg", len - 100);
    let s = open(&d);
    assert!(s.opened().index_rebuilt);
    assert_eq!(s.opened().damaged_days, [9]);
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_damaged_file_that_open_checks_fails_it() {
    // The lists, the certificates, fork choice's files, the anchor and the
    // intent are checked in full at open.
    for file in [
        "lists/roster/10-0505050505050505050505050505050505050505050505050505050505050505",
        "lists/tdh/9-0606060606060606060606060606060606060606060606060606060606060606.log",
        "certs/2.ce",
        "forkchoice/saved.bin",
        "anchor.bin",
        "finalized.bin",
    ] {
        let d = folder("damaged-file");
        let mut s = open(&d);
        filled(&mut s);
        drop(s);
        flip(&d, file, 12);
        assert_eq!(damaged_file(DiskStore::open(&d)), file);
        let _ = fs::remove_dir_all(&d);
    }
    let d = folder("damaged-marks");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    let marks = fs::read_dir(d.join("forkchoice"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .find(|n| n.starts_with("marks-"))
        .unwrap();
    flip(&d, &format!("forkchoice/{marks}"), 12);
    assert_eq!(damaged_file(DiskStore::open(&d)), format!("forkchoice/{marks}"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_damaged_log_is_refused_alone() {
    let d = folder("damaged-log");
    let mut s = open(&d);
    filled(&mut s);
    s.append(Log::Votes(11), b"other day").unwrap();
    drop(s);
    flip(&d, "evidence/votes/10.log", LOG_HEADER + 13);
    let mut s = open(&d);
    assert_eq!(s.opened().damaged_logs, [Log::Votes(10)]);
    assert!(matches!(s.read_log(Log::Votes(10)), Err(StoreError::Damaged { .. })));
    assert!(matches!(s.append(Log::Votes(10), b"x"), Err(StoreError::Damaged { .. })));
    assert_eq!(s.read_log(Log::Votes(11)).unwrap().records, [b"other day".to_vec()]);
    // Deleting it lets the day start again.
    s.delete_log(Log::Votes(10)).unwrap();
    s.append(Log::Votes(10), b"fresh").unwrap();
    assert_eq!(s.read_log(Log::Votes(10)).unwrap().records, [b"fresh".to_vec()]);
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_damaged_blob_is_refused_on_read() {
    let d = folder("damaged-blob");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    flip(&d, "evidence/holding.bin", 12);
    let s = open(&d);
    assert!(matches!(s.blob(Blob::Holding), Err(StoreError::Damaged { .. })));
    assert_eq!(s.blob(Blob::Bundle(root(8))).unwrap(), Some(b"bundle".to_vec()));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_new_folder_holds_nothing_and_its_reopen_repairs_nothing() {
    let d = folder("empty");
    let s = open(&d);
    assert!(report_is_clean(s.opened()));
    assert_eq!((s.anchor(), s.finalized(), s.saved()), (None, None, None));
    drop(s);
    assert!(report_is_clean(open(&d).opened()));
    let _ = fs::remove_dir_all(&d);
}

/// Every file under `d` with its bytes.
fn files(d: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in fs::read_dir(d).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.insert(p.clone(), fs::read(&p).unwrap());
        }
    }
    out
}

#[test]
fn a_failed_open_leaves_the_folder_as_it_found_it() {
    // Day 10 is not sealed. Its last record's checksum, changed, looks like
    // a torn tail, but the index names that record: damage. The open fails
    // and changes nothing, so the damage it reports is there to see: not
    // the bad record, nor the torn vote log, nor a temporary file a crash
    // left.
    let d = folder("failed-open");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    let seg = d.join("blocks/10.seg");
    let len = fs::read(&seg).unwrap().len();
    flip(&d, "blocks/10.seg", len - 1);
    let mut log = fs::read(d.join("evidence/votes/10.log")).unwrap();
    log.extend_from_slice(&[0x55; 9]);
    fs::write(d.join("evidence/votes/10.log"), &log).unwrap();
    fs::write(d.join("lists/roster/left.tmp"), b"half a list").unwrap();
    let before = files(&d);
    assert_eq!(damaged_file(DiskStore::open(&d)), "blocks/10.seg");
    assert_eq!(files(&d), before, "nothing cut, removed or written");
    // The record put back, the open repairs what a crash left.
    flip(&d, "blocks/10.seg", len - 1);
    let s = open(&d);
    assert_eq!(s.opened().removed, ["lists/roster/left.tmp"]);
    assert_eq!(s.opened().cut, [("evidence/votes/10.log".to_string(), 9)]);
    assert_eq!(s.read_log(Log::Votes(10)).unwrap().records, [b"v1".to_vec(), b"v2".to_vec()]);
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_move_that_could_not_be_made_durable_poisons_the_store() {
    // A file replaced or deleted whose move went through but whose flush
    // failed may come back after a power loss: the store takes no more
    // writes until it is opened again.
    for w in [
        (|s: &mut DiskStore| s.put_roster(11, &root(20), &[entry(3)])) as fn(&mut DiskStore) -> Result<(), StoreError>,
        |s| s.drop_roster(10, &root(5)),
    ] {
        let d = folder("unsure");
        let mut s = open(&d);
        filled(&mut s);
        super::super::file::fail_next_sync();
        assert!(matches!(w(&mut s), Err(StoreError::Io(_))));
        assert!(matches!(s.put_cert(9, b"x"), Err(StoreError::Poisoned)));
        drop(s);
        open(&d);
        let _ = fs::remove_dir_all(&d);
    }
}

#[test]
fn a_sealed_day_read_again_flags_a_seal_before_other_records() {
    // A sealed day whose index entries don't reach its seal is read again
    // in full; a seal there with records after it is damage, listed.
    let d = folder("seal-before");
    let mut s = open(&d);
    filled(&mut s);
    s.seal(10).unwrap();
    drop(s);
    // Day 10's segment gets a block and a second seal after its seal, and
    // the index that second seal only.
    let seg = d.join("blocks/10.seg");
    let mut log = super::super::file::Log::open(&seg, super::SEGMENT, super::SEGMENT_MAX).unwrap().log;
    let rec = record(15, 3, 7, 3, 10);
    log.append(&super::codec::Seg::Valid { record: rec, bytes: bytes_of(15) }.encode()).unwrap();
    let len = log.len();
    let hash = chain_tx::hash::keccak256(&fs::read(&seg).unwrap()[..len as usize]);
    log.append(&super::codec::Seg::Seal { len, hash }.encode()).unwrap();
    drop(log);
    let ix = d.join("blocks/index.log");
    let mut index = super::super::file::Log::open(&ix, super::INDEX, super::INDEX_MAX).unwrap().log;
    index.append(&super::codec::Entry::Seal { day: 10, len, hash }.encode()).unwrap();
    drop(index);
    let s = open(&d);
    assert_eq!(s.opened().damaged_days, [10]);
    assert!(matches!(s.block_bytes(&root(3)), Err(StoreError::Damaged { .. })));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn the_finalized_blocks_beside_outlives_damage_to_its_record() {
    // The finalized block, root 2, sits in sealed day 9, whose records open
    // doesn't read. Its record damaged, open passes, and the replay still
    // reads its Beside: finalized.bin keeps a copy. Its bytes are refused.
    let d = folder("finalized-beside");
    let mut s = open(&d);
    filled(&mut s);
    let at = match s.held.get(&root(2)) {
        Some(super::Held::Valid(slim)) => slim.offset as usize,
        other => panic!("{other:?}"),
    };
    drop(s);
    flip(&d, "blocks/9.seg", at + 60);
    let s = open(&d);
    assert_eq!(s.finalized(), Some(Finalized { height: 1, root: root(2) }));
    assert_eq!(s.beside(&root(2)).unwrap(), Some(record(2, 1, 3, 1, 9).beside));
    assert!(matches!(s.block_bytes(&root(2)), Err(StoreError::Damaged { .. })));
    drop(s);
    // After a crash between the intent and the state's commit, the state
    // is the parent's, and so is the Beside the intent gives.
    let mut s = open(&d);
    s.crash = Some(Crash::AfterIntent);
    assert!(s.commit_finalized(&root(3), 2, &diff(2)).is_err());
    drop(s);
    let s = open(&d);
    assert_eq!(s.finalized(), Some(Finalized { height: 1, root: root(2) }));
    assert_eq!(s.beside(&root(2)).unwrap(), Some(record(2, 1, 3, 1, 9).beside));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

/// Whether `r` is refused for damage in `file`.
fn damage_in<T: std::fmt::Debug>(r: Result<T, StoreError>, file: &str) -> bool {
    matches!(r, Err(StoreError::Damaged { file: ref f, .. }) if f == file)
}

#[test]
fn a_retired_days_lists_are_read_from_disk_and_open_never_reads_them() {
    // P61 3.5 and 5.2: a full node serves an old day's lists by chunk. A
    // retired day's are read from its log, never held, after a reopen too.
    let d = folder("retired");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    let lists = contract::chunked_lists();
    let s = open(&d);
    assert_eq!((s.tdh(8, &root(9)), s.tdh_kept()), (None, vec![(8, root(9)), (9, root(6))]));
    contract::same_chunks(&s, 8, &root(9), &lists);
    assert_eq!(s.tdh_read(8, &root(9)).unwrap(), Some(lists.clone()));
    drop(s);
    // Its last chunk damaged: the open passes, as it reads no retired log,
    // and that chunk and the whole read are refused, the others served.
    let name = format!("lists/tdh/8-{}.log", "09".repeat(32));
    let len = fs::read(d.join(&name)).unwrap().len();
    flip(&d, &name, len - 1);
    let s = open(&d);
    assert!(report_is_clean(s.opened()), "{:?}", s.opened());
    assert!(damage_in(s.tdh_chunk(8, &root(9), TdhList::Actors, 1), &name));
    assert!(damage_in(s.tdh_read(8, &root(9)), &name));
    assert_eq!(s.tdh_chunk(8, &root(9), TdhList::Wallets, 0).unwrap(), TdhChunk::of(&lists, TdhList::Wallets, 0));
    drop(s);
    // Its header damaged too: still not read at open, and refused on every
    // read.
    flip(&d, &name, 12);
    let s = open(&d);
    assert!(damage_in(s.tdh_lens(8, &root(9)), &name));
    assert!(damage_in(s.tdh_chunk(8, &root(9), TdhList::Wallets, 0), &name));
    drop(s);
    // Its log gone, as a drop that died after the log: open removes the
    // marker naming no log, and the day is gone.
    fs::remove_file(d.join(&name)).unwrap();
    let s = open(&d);
    let marker = format!("lists/tdh/8-{}.retired", "09".repeat(32));
    assert_eq!(s.opened().removed, [marker]);
    assert_eq!((s.tdh_kept(), s.tdh_read(8, &root(9)).unwrap()), (vec![(9, root(6))], None));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_tdh_log_laid_out_at_other_chunk_sizes_is_served_at_this_builds() {
    // A log another build wrote, its chunks of other sizes, held and then
    // retired: its chunks are cut at this build's sizes
    // (chain_block::tdh_chunks).
    let d = folder("tdh-sizes");
    let lists = contract::chunked_lists();
    let mut s = open(&d);
    let p = s.tdh_path(7, &root(2));
    s.write_tdh(&p, &lists, [512, 128, 64, 16]).unwrap();
    drop(s);
    let mut s = open(&d);
    assert_eq!(s.tdh(7, &root(2)), Some(&lists));
    s.retire_tdh(7, &root(2)).unwrap();
    contract::same_chunks(&s, 7, &root(2), &lists);
    assert_eq!(s.tdh_read(7, &root(2)).unwrap(), Some(lists));
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_chunk_out_of_its_place_is_refused() {
    // A day's first record with two chunks' offsets swapped: each names a
    // good record, but another chunk's. The whole read refuses the log, so
    // a held day fails the open; a retired day's chunk read refuses the
    // record its offset names, and serves the chunks still in place.
    use super::codec::{self, TdhMeta};
    use crate::store::file::{self, Log as FileLog, LogWriter};
    let lists = contract::chunked_lists();
    let (sizes, lens) = (super::chunk_sizes(), TdhList::lens(&lists).unwrap());
    let mut spans = Vec::new();
    for (l, list) in TdhList::ALL.into_iter().enumerate() {
        let (len, size) = (lens[l] as usize, sizes[l] as usize);
        for (i, from) in (0..len).step_by(size).enumerate() {
            spans.push((list, i as u32, from, (from + size).min(len)));
        }
    }
    let mut at = LOG_HEADER as u64 + FileLog::framed_len(TdhMeta::len_for(spans.len()));
    let mut offsets = Vec::new();
    for &(list, _, from, to) in &spans {
        offsets.push(at);
        at += FileLog::framed_len(codec::tdh_chunk_len(&lists, list, from, to));
    }
    // Wallet chunks 0 and 1, 256 entries each.
    offsets.swap(0, 1);
    let d = folder("tdh-swapped");
    drop(open(&d));
    let name = format!("lists/tdh/7-{}.log", "02".repeat(32));
    let mut w = LogWriter::new(&d.join(&name), super::TDH, super::TDH_MAX).unwrap();
    w.push(&TdhMeta { sizes, lens, offsets }.encode()).unwrap();
    for &(list, i, from, to) in &spans {
        w.push(&codec::tdh_chunk_bytes(&lists, list, i, from, to)).unwrap();
    }
    w.finish().unwrap();
    assert_eq!(damaged_file(DiskStore::open(&d)), name, "held: the whole read");
    let marker = d.join(format!("lists/tdh/7-{}.retired", "02".repeat(32)));
    file::write_checked(&marker, super::RETIRED, super::VERSION, &[]).unwrap();
    let s = open(&d);
    for i in [0, 1] {
        assert!(damage_in(s.tdh_chunk(7, &root(2), TdhList::Wallets, i), &name), "wallet chunk {i}");
    }
    let w2 = s.tdh_chunk(7, &root(2), TdhList::Wallets, 2).unwrap();
    assert_eq!(w2, TdhChunk::of(&lists, TdhList::Wallets, 2));
    assert!(damage_in(s.tdh_read(7, &root(2)), &name), "retired: the whole read");
    drop(s);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_tdh_file_of_another_layout_is_said_and_left() {
    // A file in lists/tdh the store doesn't name, as an older layout's
    // `<day>-<root>` with no extension: open says so and leaves it, its
    // lists not loaded.
    let d = folder("tdh-other");
    let mut s = open(&d);
    filled(&mut s);
    drop(s);
    let old = format!("lists/tdh/5-{}", "07".repeat(32));
    fs::write(d.join(&old), b"an older layout's lists").unwrap();
    let s = open(&d);
    assert_eq!(s.opened().ignored, std::slice::from_ref(&old));
    assert_eq!(s.tdh_kept(), [(8, root(9)), (9, root(6))]);
    drop(s);
    assert!(d.join(&old).is_file());
    let _ = fs::remove_dir_all(&d);
}
