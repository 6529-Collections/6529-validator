//! Pre-merge blocks from era1 (finding 7): a real era1 file, epoch 1,630
//! of mainnet trimmed to blocks 13,360,862-13,360,864 around Gradients'
//! deployment (`tests/fixtures/README.md`), read strictly, its headers
//! proven to EIP-7643's epoch root, its receipts and bodies checked against
//! them, and its logs of A_N committed as checked segments. Then forged
//! files: only Ethereum's accumulator makes checked segments, and every
//! header is linked to the next. And the history and logs roots of the
//! real logs, against `scripts/history_vectors.py`.

mod common;

use common::{fixture_block, read_json, tmp, FIXTURES};
use eth::canonical::{history_root, logs_root, prepare_checked};
use eth::contracts::{GRADIENTS, HISTORY_START};
use eth::era1::{
    epoch_root, record_proof, scan_dir, scan_file, scan_file_after, Era1File, HeaderRecord, PreMergeAccumulator,
    VerifiedEra1, EPOCH_SIZE,
};
use eth::history::{anchor_bundle, HistoryBundle, ProvenHistory};
use eth::scan::{check_block, BlockOutcome};
use eth::store::{AnchorKind, Segment, SegmentMode};
use eth::{Error, IngestedLog, MemorySink, ScanConfig, SegmentSink, Store};
use ethverify::json::{header_from_json_scheduled, receipts_from_json, transactions_from_json};
use ethverify::{Header, Schedule, Schema, B256, DAY, U256};
use std::io::Write;
use std::path::{Path, PathBuf};

const FIRST: u64 = 13_360_862;
const DEPLOYMENT: u64 = 13_360_863;
const LAST: u64 = 13_360_864;

fn fixture() -> PathBuf {
    Path::new(FIXTURES).join("era1-13360862-13360864.era1")
}

fn proofs() -> Vec<[B256; 15]> {
    let doc = read_json(&format!("{FIXTURES}/era1-13360862-13360864-proofs.json"));
    doc["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            let v: Vec<B256> =
                b["proof"].as_array().unwrap().iter().map(|h| h.as_str().unwrap().parse().unwrap()).collect();
            <[B256; 15]>::try_from(v).unwrap()
        })
        .collect()
}

fn verified() -> VerifiedEra1 {
    let acc = PreMergeAccumulator::mainnet();
    let era = VerifiedEra1::verify_with_proofs(Era1File::open(&fixture()).unwrap(), &acc, &proofs()).unwrap();
    assert!(era.is_mainnet());
    era
}

fn b(s: &str) -> B256 {
    s.parse().unwrap()
}

#[test]
fn a_trimmed_epoch_reads_strictly_and_its_headers_prove_to_the_epoch_root() {
    let acc = PreMergeAccumulator::mainnet();
    let file = Era1File::open(&fixture()).unwrap();
    assert_eq!((file.start(), file.end(), file.epoch()), (FIRST, LAST, 1_630));
    // The trimmed file keeps the epoch's own accumulator entry, which is
    // EIP-7643's root of epoch 1,630 (and the start of the file's name on
    // the Nimbus mirror, mainnet-01630-d52d9f3e.era1).
    assert_eq!(file.accumulator(), acc.epoch_root(1_630).unwrap());
    assert!(format!("{:#x}", file.accumulator()).starts_with("0xd52d9f3e"));
    // The block hash of 13,360,862, as JSON-RPC servers report it.
    assert_eq!(
        file.records()[0].block_hash,
        "0x4859dd745a40fe20cf1db1471bc9882230cf2aea6775be48e982ed965136d363".parse::<B256>().unwrap()
    );
    // Part of an epoch cannot pass as the whole.
    assert!(matches!(VerifiedEra1::verify(file.clone(), &acc), Err(Error::Unavailable { .. })));
    // With proofs it verifies; a proof of another block, or of another
    // total difficulty, does not.
    let p = proofs();
    assert!(VerifiedEra1::verify_with_proofs(file.clone(), &acc, &p).is_ok());
    let mut swapped = p.clone();
    swapped.swap(0, 1);
    assert!(VerifiedEra1::verify_with_proofs(file.clone(), &acc, &swapped).is_err());
    let mut td = p.clone();
    td[1][0].0[0] ^= 1;
    assert!(VerifiedEra1::verify_with_proofs(file, &acc, &td).is_err());
    // A record's proof checks against the right index only.
    let r = HeaderRecord { block_hash: B256::ZERO, total_difficulty: U256::ZERO };
    assert!(!eth::era1::verify_record_proof(acc.epoch_root(1_630).unwrap(), FIRST % 8192, &r, &p[0]));
}

#[test]
fn the_deployment_blocks_logs_come_out_checked() {
    let era = verified();
    let mut sink = MemorySink::default();
    let mut cfg = ScanConfig::mainnet();
    cfg.segment_blocks = 2;
    let report = scan_file(&mut sink, &era, &cfg, FIRST, LAST).unwrap();
    assert_eq!(report.stats.blocks, 3);
    assert_eq!(sink.segments().len(), 2);
    // Gradients' constructor: OwnershipTransferred and 101 mints, in its
    // deployment transaction (index 138; a JSON-RPC receipt of that
    // transaction lists the same 102 logs, logIndex 190-291).
    let logs = sink.logs();
    assert_eq!(logs.len(), 102);
    assert!(logs.iter().all(|l| l.block_number == DEPLOYMENT && l.address == GRADIENTS.address));
    assert!(logs.iter().all(|l| l.tx_hash == GRADIENTS.deployment_tx && l.tx_index == 138));
    assert_eq!((logs[0].log_index, logs[101].log_index), (190, 291));
    // The deployment block as B: every log is in it, stamped T.
    let cutoff = (DEPLOYMENT, logs[0].block_timestamp);
    let decoded = eth::canonical::decode_logs(&logs, cutoff, &tdh_core::registry::Registry::v1_0()).unwrap();
    assert_eq!((decoded.transfers.len(), decoded.ignored), (101, 1));
    for s in sink.segments() {
        let c = s.commit();
        assert_eq!((c.mode(), c.anchor_kind()), (SegmentMode::Checked, AnchorKind::PreMergeAccumulator));
        assert_eq!(c.addresses(), eth::contracts::address_set().as_slice());
        // Before 0.1.0-rc.24's horizon: stored with it, so rc.24 reads it.
        assert_eq!(c.schedule().horizon(), Some(eth::scan::PREVIOUS_HORIZON));
    }
    assert_eq!(sink.segments()[1].commit().from_parent_hash(), sink.segments()[0].commit().to_hash());
}

#[test]
fn era1_segments_go_into_a_store_and_a_scan_continues_from_them() {
    let era = verified();
    let dir = tmp("era1-store");
    {
        let mut store = Store::open(&dir).unwrap();
        scan_file(&mut store, &era, &ScanConfig::mainnet(), FIRST, DEPLOYMENT).unwrap();
        // The next range must follow, by number and by hash.
        assert!(scan_file(&mut store, &era, &ScanConfig::mainnet(), FIRST, LAST).is_err());
        scan_file(&mut store, &era, &ScanConfig::mainnet(), LAST, LAST).unwrap();
    }
    let store = Store::open(&dir).unwrap();
    assert_eq!(store.mode_ranges(), vec![(FIRST, LAST, SegmentMode::Checked, AnchorKind::PreMergeAccumulator)]);
    assert_eq!(store.log_count(), 102);
    assert_eq!(store.last_commit().unwrap().to_hash(), era.file().records()[2].block_hash);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_damaged_file_is_refused() {
    let bytes = std::fs::read(fixture()).unwrap();
    let dir = tmp("era1-damaged");
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, b: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, b).unwrap();
        p
    };
    // Cut short, or with a byte after the index.
    assert!(Era1File::open(&write("short.era1", &bytes[..bytes.len() - 1])).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Era1File::open(&write("long.era1", &longer)).is_err());
    // A flipped byte in the first header's snappy frame: its CRC fails.
    let mut header = bytes.clone();
    header[8 + 8 + 20] ^= 1;
    assert!(Era1File::open(&write("header.era1", &header)).is_err());
    // A block index pointing elsewhere.
    let mut index = bytes.clone();
    let n = index.len();
    index[n - 16] ^= 8;
    assert!(Era1File::open(&write("index.era1", &index)).is_err());
    // A flipped byte deep in the deployment block's receipts: the file
    // opens (receipts are read lazily) and the scan refuses the block.
    let acc = PreMergeAccumulator::mainnet();
    let mut receipts = bytes.clone();
    receipts[bytes.len() / 2] ^= 1;
    let file = Era1File::open(&write("receipts.era1", &receipts)).unwrap();
    let era = VerifiedEra1::verify_with_proofs(file, &acc, &proofs()).unwrap();
    let err = scan_file(&mut MemorySink::default(), &era, &ScanConfig::mainnet(), FIRST, LAST).unwrap_err();
    assert!(matches!(err, Error::InputInvalid(_) | Error::Unavailable { .. }), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// Forged files. The verifier's proofs of concept of the review (variants A
// and B): a caller's accumulator authenticated a forged epoch, and headers
// inside a segment were not linked to each other.

fn snappy(data: &[u8]) -> Vec<u8> {
    let mut w = snap::write::FrameEncoder::new(Vec::new());
    w.write_all(data).unwrap();
    w.into_inner().unwrap()
}

fn entry(out: &mut Vec<u8>, ty: [u8; 2], data: &[u8]) -> u64 {
    let at = out.len() as u64;
    out.extend_from_slice(&ty);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(data);
    at
}

/// The records of `headers`: as if each block had difficulty 1 from the
/// genesis on, total difficulty its number plus one.
fn records(headers: &[Header]) -> Vec<HeaderRecord> {
    headers
        .iter()
        .map(|h| HeaderRecord { block_hash: h.hash(), total_difficulty: U256::from(h.number() + 1) })
        .collect()
}

/// An era1 file of `headers` (empty bodies and receipts), with the root of
/// their records as its accumulator entry.
fn write_era1(path: &Path, headers: &[Header]) {
    let mut out = Vec::new();
    entry(&mut out, [0x65, 0x32], &[]);
    let mut offsets = Vec::new();
    for (h, r) in headers.iter().zip(records(headers)) {
        offsets.push(entry(&mut out, [3, 0], &snappy(h.rlp())));
        entry(&mut out, [4, 0], &snappy(&[0xc2, 0xc0, 0xc0]));
        entry(&mut out, [5, 0], &snappy(&[0xc0]));
        entry(&mut out, [6, 0], &r.total_difficulty.to_le_bytes::<32>());
    }
    entry(&mut out, [7, 0], epoch_root(&records(headers)).as_slice());
    let index_at = out.len() as i64;
    let mut index = headers[0].number().to_le_bytes().to_vec();
    for o in offsets {
        index.extend_from_slice(&(o as i64 - index_at).to_le_bytes());
    }
    index.extend_from_slice(&(headers.len() as u64).to_le_bytes());
    entry(&mut out, [0x66, 0x32], &index);
    std::fs::write(path, out).unwrap();
}

/// A London header; `bloom` proves absence of A_N when set.
fn london(number: u64, parent: B256, timestamp: u64, bloom: bool) -> Header {
    let inner = ethverify::alloy_consensus::Header {
        parent_hash: parent,
        number,
        timestamp,
        difficulty: U256::from(1u8),
        gas_limit: 30_000_000,
        base_fee_per_gas: Some(7),
        logs_bloom: if bloom { common::unrelated_bloom() } else { Default::default() },
        ..Default::default()
    };
    Header::from_fields(inner, Schema::London).unwrap()
}

/// `n` linked London headers from `first`, 13 s apart from `first_ts`.
fn chain(first: u64, n: u64, first_ts: u64, parent: B256) -> Vec<Header> {
    let mut out: Vec<Header> = Vec::new();
    for i in 0..n {
        let p = out.last().map_or(parent, Header::hash);
        out.push(london(first + i, p, first_ts + 13 * i, true));
    }
    out
}

/// An accumulator whose epoch root covers `headers` at their positions in
/// their epoch (zero records elsewhere), and each header's proof.
fn forged_accumulator(headers: &[Header]) -> (PreMergeAccumulator, Vec<[B256; 15]>) {
    let epoch = headers[0].number() / EPOCH_SIZE;
    let pos = |h: &Header| (h.number() % EPOCH_SIZE) as usize;
    let mut list =
        vec![HeaderRecord { block_hash: B256::ZERO, total_difficulty: U256::ZERO }; pos(headers.last().unwrap()) + 1];
    for (h, r) in headers.iter().zip(records(headers)) {
        list[pos(h)] = r;
    }
    let mut roots = vec![B256::ZERO; epoch as usize + 1];
    roots[epoch as usize] = epoch_root(&list);
    let proofs = headers.iter().map(|h| record_proof(&list, pos(h))).collect();
    (PreMergeAccumulator::from_epoch_roots(roots).unwrap(), proofs)
}

/// Variant A: a forged chain from A_N's history start that crosses a
/// midnight, with no log of A_N, authenticated by an accumulator made for
/// it. It used to give a `Prepared<FullCheck>` with Gradients' 102
/// deployment logs gone. Its segments are now development-mode ones, and
/// against Ethereum's accumulator its proofs fail.
#[test]
fn a_forged_epoch_with_its_own_accumulator_is_never_checked() {
    let day = 18_906u64; // 2021-10-06
    let t_n = day * DAY;
    let headers: Vec<Header> = {
        let mut out: Vec<Header> = Vec::new();
        for i in 0..10u64 {
            let p = out.last().map_or(B256::repeat_byte(0x42), Header::hash);
            out.push(london(HISTORY_START + i, p, t_n - 60 + 13 * i, false));
        }
        out
    };
    let dir = tmp("era1-forged-a");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("forged.era1");
    write_era1(&path, &headers);
    let (acc, forged_proofs) = forged_accumulator(&headers);
    assert!(!acc.is_mainnet());
    // Against Ethereum's accumulator, the forged blocks do not prove.
    let err = VerifiedEra1::verify_with_proofs(
        Era1File::open(&path).unwrap(),
        &PreMergeAccumulator::mainnet(),
        &forged_proofs,
    )
    .unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    // Against its own, the file verifies, but its blocks are not Ethereum's.
    let era = VerifiedEra1::verify_with_proofs(Era1File::open(&path).unwrap(), &acc, &forged_proofs).unwrap();
    assert!(!era.is_mainnet());
    let mut store = Store::open(&dir.join("store")).unwrap();
    scan_file(&mut store, &era, &ScanConfig::mainnet(), HISTORY_START, HISTORY_START + 9).unwrap();
    for c in store.commits() {
        assert_eq!((c.mode(), c.anchor_kind()), (SegmentMode::UncheckedHistory, AnchorKind::None));
    }
    assert_eq!(store.boundary(day).map(|b| b.number()), Some(HISTORY_START + 4), "the witness is still found");
    let err = prepare_checked(&store, day, eth::scan::MAINNET_HORIZON).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err}");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Variant B: a forged block 13,360,863 before the real 13,360,864, with an
/// accumulator that covers both. The real block's parentHash is not the
/// forged block's hash: the link refuses it, whatever the accumulator.
#[test]
fn a_forged_block_before_a_real_one_does_not_link() {
    let real864 = verified().header(LAST, &ScanConfig::mainnet()).unwrap();
    let forged863 = london(DEPLOYMENT, B256::repeat_byte(0x42), real864.timestamp() - 13, false);
    let dir = tmp("era1-forged-b");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("forged.era1");
    write_era1(&path, &[forged863.clone(), real864.clone()]);
    let (acc, forged_proofs) = forged_accumulator(&[forged863, real864]);
    let era = VerifiedEra1::verify_with_proofs(Era1File::open(&path).unwrap(), &acc, &forged_proofs).unwrap();
    let mut store = Store::open(&dir.join("store")).unwrap();
    let err = scan_file(&mut store, &era, &ScanConfig::mainnet(), DEPLOYMENT, LAST).unwrap_err();
    assert!(matches!(err, Error::Verify { .. }), "{err}");
    assert!(store.last_commit().is_none(), "nothing committed");
    // In segments of one block each, the link across the two is refused.
    let mut cfg = ScanConfig::mainnet();
    cfg.segment_blocks = 1;
    assert!(scan_file(&mut store, &era, &cfg, DEPLOYMENT, LAST).is_err());
    assert_eq!(store.commits().len(), 1, "only the first block");
    // Against Ethereum's accumulator the forged block does not prove.
    assert!(VerifiedEra1::verify_with_proofs(
        Era1File::open(&path).unwrap(),
        &PreMergeAccumulator::mainnet(),
        &forged_proofs
    )
    .is_err());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The last header of one file links to the next file's first parentHash:
/// a file of another chain cannot follow, though its numbers do.
#[test]
fn a_file_of_another_chain_does_not_follow() {
    let first = 13_400_000u64;
    let a = chain(first, 5, 1_634_000_000, B256::repeat_byte(1));
    let b2 = chain(first + 5, 5, 1_634_000_065, B256::repeat_byte(2));
    let dir = tmp("era1-two-chains");
    std::fs::create_dir_all(&dir).unwrap();
    let (pa, pb) = (dir.join("a.era1"), dir.join("b.era1"));
    write_era1(&pa, &a);
    write_era1(&pb, &b2);
    let mut both = a.clone();
    both.extend(b2.iter().cloned());
    let (acc, proofs) = forged_accumulator(&both);
    let era_a = VerifiedEra1::verify_with_proofs(Era1File::open(&pa).unwrap(), &acc, &proofs[..5]).unwrap();
    let era_b = VerifiedEra1::verify_with_proofs(Era1File::open(&pb).unwrap(), &acc, &proofs[5..]).unwrap();
    let mut sink = MemorySink::default();
    scan_file(&mut sink, &era_a, &ScanConfig::mainnet(), first, first + 4).unwrap();
    let err = scan_file(&mut sink, &era_b, &ScanConfig::mainnet(), first + 5, first + 9).unwrap_err();
    assert!(err.to_string().contains("does not follow"), "{err}");
    // The continuation of the same chain does.
    let c = chain(first + 5, 5, 1_634_000_065, a[4].hash());
    let pc = dir.join("c.era1");
    write_era1(&pc, &c);
    let mut both = a.clone();
    both.extend(c.iter().cloned());
    let (acc, proofs) = forged_accumulator(&both);
    let era_c = VerifiedEra1::verify_with_proofs(Era1File::open(&pc).unwrap(), &acc, &proofs[5..]).unwrap();
    scan_file(&mut sink, &era_c, &ScanConfig::mainnet(), first + 5, first + 9).unwrap();
    assert_eq!(sink.segments()[1].commit().from_parent_hash(), a[4].hash());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The review's LOW item: the cutoff witness across an era1 junction. An
/// era1 range that starts a file right after a development-mode segment
/// (which stores no header) records the midnight between the two once it
/// has block `from - 1`'s header: given to `scan_file_after`, or by
/// `scan_dir` from the previous epoch's file.
#[test]
fn the_witness_across_an_era1_junction_is_recorded() {
    let epoch = 1_631u64;
    let start = epoch * EPOCH_SIZE;
    let day = 18_907u64;
    let t_n = day * DAY;
    // Five blocks of epoch 1,630, the last stamped a second before t_N,
    // then the whole of epoch 1,631, its first block 12 s after t_N.
    let before = chain(start - 5, 5, t_n - 1 - 4 * 13, B256::repeat_byte(3));
    assert_eq!(before[4].timestamp(), t_n - 1);
    let mut epoch_headers: Vec<Header> = Vec::with_capacity(EPOCH_SIZE as usize);
    for i in 0..EPOCH_SIZE {
        let p = epoch_headers.last().map_or(before[4].hash(), Header::hash);
        epoch_headers.push(london(start + i, p, t_n + 12 + 13 * i, true));
    }
    let dir = tmp("era1-junction");
    std::fs::create_dir_all(&dir).unwrap();
    let mut roots = vec![B256::ZERO; epoch as usize + 1];
    roots[epoch as usize - 1] = B256::repeat_byte(0x16);
    roots[epoch as usize] = epoch_root(&records(&epoch_headers));
    let acc = PreMergeAccumulator::from_epoch_roots(roots.clone()).unwrap();
    let name =
        |e: u64| format!("mainnet-{e:05}-{}.era1", ethverify::alloy_primitives::hex::encode(&roots[e as usize][..4]));
    write_era1(&dir.join(name(epoch - 1)), &before);
    write_era1(&dir.join(name(epoch)), &epoch_headers);
    // The development-mode history up to the junction.
    let unchecked = || {
        Segment::unchecked(
            (start - 5, start - 1),
            before[0].parent_hash(),
            (before[4].hash(), before[4].timestamp()),
            &eth::contracts::address_set(),
            vec![],
        )
        .unwrap()
    };
    let era = VerifiedEra1::verify(Era1File::open(&dir.join(name(epoch))).unwrap(), &acc).unwrap();
    let to = start + 9;

    // Without the header before, nothing tells where the midnight fell.
    let mut sink = MemorySink::default();
    sink.commit(unchecked()).unwrap();
    scan_file(&mut sink, &era, &ScanConfig::mainnet(), start, to).unwrap();
    assert!(sink.boundaries().is_empty());

    // With it, the witness is recorded: B_N the last unchecked block.
    let mut sink = MemorySink::default();
    sink.commit(unchecked()).unwrap();
    scan_file_after(&mut sink, &era, &ScanConfig::mainnet(), start, to, Some(before[4].rlp())).unwrap();
    let w = sink.boundaries();
    assert_eq!((w.len(), w[0].day(), w[0].number(), w[0].hash()), (1, day, start - 1, before[4].hash()));
    assert_eq!(w[0].next_hash(), epoch_headers[0].hash());

    // Another block's header is refused.
    let mut sink = MemorySink::default();
    sink.commit(unchecked()).unwrap();
    let err = scan_file_after(&mut sink, &era, &ScanConfig::mainnet(), start, to, Some(before[3].rlp())).unwrap_err();
    assert!(matches!(err, Error::Verify { .. }), "{err}");

    // scan_dir takes it from the previous epoch's file.
    let mut sink = MemorySink::default();
    sink.commit(unchecked()).unwrap();
    let report = scan_dir(&mut sink, &dir, &acc, &ScanConfig::mainnet(), start, to, &mut |_| {}).unwrap();
    assert_eq!(report.boundaries.iter().map(|b| (b.day(), b.number())).collect::<Vec<_>>(), vec![(day, start - 1)]);
    // Without that file, scan_dir cannot record it and refuses.
    std::fs::remove_file(dir.join(name(epoch - 1))).unwrap();
    let mut sink = MemorySink::default();
    sink.commit(unchecked()).unwrap();
    let err = scan_dir(&mut sink, &dir, &acc, &ScanConfig::mainnet(), start, to, &mut |_| {}).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------
// P53 §4.6's history leaf on real data.

/// Gradients' 102 deployment logs and the logs of the recorded JSON blocks,
/// each checked against its header: their logsRoot (P28 §5.4's leaf) and
/// historyRoot (P53 §4.6's), as `scripts/history_vectors.py` computes them
/// with the network's P28 helpers and its own era1, snappy and RLP readers.
/// The logsRoots also equal the ones the review computed independently.
#[test]
fn history_and_logs_roots_match_an_independent_python_build() {
    let era = verified();
    let dir = tmp("era1-history-vectors");
    let mut store = Store::open(&dir).unwrap();
    scan_file(&mut store, &era, &ScanConfig::mainnet(), FIRST, LAST).unwrap();
    let logs = store.logs(0, LAST).unwrap();
    assert_eq!((logs[0].block_timestamp, logs[0].tx_hash), (1_633_461_296, GRADIENTS.deployment_tx));
    let h = store.history_commitment(LAST).unwrap();
    assert_eq!((h.root, h.count), (b("0x413cea38dd893a5adbe3cccc1537ecef16069afa35d0bab12d9861ffb70d3c26"), 102));
    assert_eq!(history_root(&logs).unwrap(), h);
    assert_eq!(
        B256::from(eth::canonical::history_leaf(&logs[0]).unwrap()),
        b("0x67bf4037c95051043244153aeffc0c487d85dfc005bebb48eabef24ba3e19317")
    );
    for (n, want) in [
        (1usize, "0x9057c29925d0593c8e007c601b211ccb48c8c8d4b9796ce435a1cc08a878fe13"),
        (2, "0x9ac0af0ab873cd6b7e31e59eb005ac5c8926ee6daead554484dc3dd5e48c2d49"),
        (101, "0x879ed96a653fcb31096a23b683cf87bb257de51e9fb0d980ed9ce8fa905a8cae"),
    ] {
        assert_eq!(history_root(&logs[..n]).unwrap().root, b(want), "first {n}");
    }
    assert_eq!(logs_root(&logs).unwrap().root, b("0x91278176f0087f4bb37424ac00a19f613d40e9e4f282d152c9068bc8c1927018"));
    let mut all = logs;
    for (n, logs_want, history_want) in [
        (
            19_185_167u64,
            "0xd23079ef97c2cb7bc48e56262e9815d6b5bc24601162104957ebdea4e57bf64e",
            "0xe3159ca9af9c907093ea426c758e3b583c4401c47fa417da8b3873fe2950921e",
        ),
        (
            26_066_231,
            "0xcf41994925db536451e452d88aa29c93c8874dfbd596f07b83219fbb79153d47",
            "0x6eda5b2b74351ae8048767eadce6f4d8a6688c37d1f4cfb9bf594fd4e59f9ca2",
        ),
        (
            26_192_078,
            "0x8e109f5b3901fe4b1bf093447dc56f5604539bfbd1ecc8db4a54b65da3cfb48e",
            "0x3a00ffccb07d953844a9912a993061b01796c3b3ff39d8745bd9e11f9e783b5a",
        ),
        (
            26_193_736,
            "0x6df4ba27afe3a44a43365069cf4eeabcc38e2eb0d04fefef284a60611a82c212",
            "0x3f4a1edec07eb3c2199c9b9f7355929a905e64907190f8de05f91936f11711ac",
        ),
    ] {
        let fb = fixture_block(n);
        let header = header_from_json_scheduled(&fb.header, &Schedule::mainnet()).unwrap();
        let receipts = receipts_from_json(fb.receipts.as_ref().unwrap()).unwrap();
        let txs = transactions_from_json(fb.block.as_ref().unwrap()["transactions"].as_array().unwrap()).unwrap();
        let BlockOutcome::Logs(found) =
            check_block(&header, Some(&receipts), Some(&txs), &eth::contracts::address_set()).unwrap()
        else {
            panic!("block {n} has logs of A_N")
        };
        assert_eq!(logs_root(&found).unwrap().root, b(logs_want), "logsRoot of block {n}");
        assert_eq!(history_root(&found).unwrap().root, b(history_want), "historyRoot of block {n}");
        all.extend(found);
    }
    assert_eq!(
        history_root(&all).unwrap(),
        eth::HistoryCommitment {
            root: b("0x0bf298200e7a4bbdc3ce556d8cae70800452862999a034d33ae86db30752c996"),
            count: 106
        }
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The review's two bundle seams, on the real deployment logs: under P28's
/// leaf, a bundle anchored to the history's root could carry timestamps
/// shifted by 400 days and other transaction hashes, or indexes moved by
/// 2^32 that hashed like their truncation. Neither passes now.
#[test]
fn an_anchored_bundle_cannot_carry_other_times_hashes_or_indexes() {
    let era = verified();
    let mut sink = MemorySink::default();
    scan_file(&mut sink, &era, &ScanConfig::mainnet(), FIRST, LAST).unwrap();
    let last = era.header(LAST, &ScanConfig::mainnet()).unwrap();
    let honest = HistoryBundle {
        start: FIRST,
        start_parent_hash: B256::ZERO,
        through: LAST,
        through_hash: last.hash(),
        through_timestamp: last.timestamp(),
        logs: sink.logs(),
    };
    let proven = ProvenHistory {
        cut_number: LAST,
        cut_hash: last.hash(),
        cut_timestamp: last.timestamp(),
        history: honest.commitment().unwrap(),
    };
    assert!(anchor_bundle(HistoryBundle::decode(&honest.encode()).unwrap(), &proven).is_ok());
    let mut forged = honest.clone();
    for l in &mut forged.logs {
        l.block_timestamp -= 400 * 86_400;
    }
    let received = HistoryBundle::decode(&forged.encode()).unwrap();
    assert!(matches!(anchor_bundle(received, &proven), Err(Error::Unavailable { .. })), "shifted times");
    let mut forged = honest.clone();
    for l in &mut forged.logs {
        l.tx_hash = B256::repeat_byte(0xee);
    }
    let received = HistoryBundle::decode(&forged.encode()).unwrap();
    assert!(matches!(anchor_bundle(received, &proven), Err(Error::Unavailable { .. })), "other tx hashes");
    let mut moved = honest.clone();
    let l: &mut IngestedLog = moved.logs.last_mut().unwrap();
    l.log_index += 1 << 32;
    l.tx_index += 1 << 32;
    assert!(matches!(HistoryBundle::decode(&moved.encode()), Err(Error::InputInvalid(_))), "indexes past 32 bits");
    assert!(matches!(anchor_bundle(moved, &proven), Err(Error::InputInvalid(_))));
}
