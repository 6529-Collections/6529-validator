//! Pre-merge history from era1 files (P27 §3.5, P53 §11.4), checked
//! against Ethereum's pre-merge accumulator (EIP-7643).
//!
//! Public servers no longer serve pre-merge receipts (EIP-4444: PublicNode
//! answers `null` before block 15,500,000), and A_N's history starts at
//! block 13,360,863, 2.2 million blocks before the merge. era1 files carry
//! those blocks' headers, bodies and receipts, and their headers check
//! against a root frozen at the merge, so the files can come from anywhere:
//! the operator supplies them, or downloads them from any mirror.
//!
//! # The format
//!
//! An era1 file is an e2store file: entries of `type (2 bytes) || length
//! (u32, little-endian) || reserved (2 zero bytes) || data`:
//!
//! ```text
//! era1        := Version | block-tuple* | Accumulator | BlockIndex
//! block-tuple := CompressedHeader | CompressedBody | CompressedReceipts | TotalDifficulty
//! Version            "e2"   empty
//! CompressedHeader   03 00  snappyFramed(rlp(header))
//! CompressedBody     04 00  snappyFramed(rlp([transactions, uncles]))
//! CompressedReceipts 05 00  snappyFramed(rlp([receipt, ...])), each in its consensus encoding
//! TotalDifficulty    06 00  uint256, little-endian
//! Accumulator        07 00  hash_tree_root(List[HeaderRecord, 8192]) of the file's blocks
//! BlockIndex         "f2"   starting number | one offset per block | count, 8 bytes each,
//!                           offsets relative to the BlockIndex entry
//! ```
//!
//! [`Era1File::open`] reads a file strictly: exactly that layout, nothing
//! else, consecutive block numbers, an index that points at each block's
//! header entry, snappy frames whose CRC-32C checks pass (the `snap`
//! crate), and caps on every length before anything is allocated.
//!
//! # The accumulator
//!
//! ```text
//! HeaderRecord = Container[block_hash: Bytes32, total_difficulty: uint256]
//! EpochRecord  = List[HeaderRecord, 8192]
//! HistoricalHashesAccumulator = Container[historical_epochs: List[Bytes32, 2048],
//!                                         current_epoch: EpochRecord]
//! ```
//!
//! EIP-7643 fixes the accumulator's root at
//! `0xec8e040fd6c557b41ca8ddd38f7e9d58a9281918dc92bdb72342a38fb085e701`
//! and lists its 1,897 epoch roots (blocks 0 to 15,537,393, 8,192 a
//! epoch, the last one 5,362 blocks). They are compiled into the crate as
//! [`PRE_MERGE_EPOCH_ROOTS`] (parsed at compile time from
//! `pre_merge_epochs.txt`), and a test checks that they hash to that root.
//! On 2026-10-15 the 1,897 roots were compared with these sources, and all
//! agreed:
//!
//! | Source | What it lists |
//! | --- | --- |
//! | EIP-7643, `ethereum/EIPs` `EIPS/eip-7643.md` (last changed in `ee07a4b`), "Test Cases" | All 1,897 roots, and the accumulator root |
//! | EthereumJS's Portal client, `ethereumjs/ultralight` `packages/portalnetwork/src/networks/history/data/epochHashes.ts` (`5b60809`) | All 1,897 roots |
//! | The Portal network's `ethereum/portal-accumulators` `epoch_index.txt` (`a723871`) | Epochs 0 to 1,895 with their last block |
//! | go-ethereum's era1 downloader, `ethereum/go-ethereum` `internal/era/eradl/checksums_mainnet.txt` (`3ceec0e`) | The first four bytes of all 1,897, in the files' names (`mainnet-01630-d52d9f3e.era1`) |
//!
//! Only this accumulator authenticates anything.
//! [`PreMergeAccumulator::from_epoch_roots`] makes another one (a test
//! network's, or a test's), but a file checked against it is not taken as
//! Ethereum's history: [`scan_file`] commits its blocks as development-mode
//! segments ([`SegmentMode::UncheckedHistory`]), which no signable input
//! accepts.
//!
//! [`VerifiedEra1::verify`] checks a whole epoch: the records of its blocks
//! (each header's keccak256 and its total difficulty) must hash to the
//! file's accumulator entry and to the epoch's root. Every header of the
//! file is then authenticated: Ethereum's canonical block at its height.
//! [`VerifiedEra1::verify_with_proofs`] checks blocks of a file that holds
//! only part of an epoch, each with a Merkle proof of its record to the
//! epoch root (the shape of the Portal network's
//! `BlockProofHistoricalHashesAccumulator`, 15 hashes).
//!
//! # The scan
//!
//! [`scan_file`] then does for the file's blocks what [`crate::scan`] does
//! for linked headers. The headers are linked as well as proven: each must
//! hash to its successor's parentHash (`ethverify::verify_chain`), the
//! first to the hash the sink's last commit ends with, and the last is the
//! hash the next segment must start from. Then bloom or receipts against
//! receiptsRoot, and for a block with a log of A_N its transactions against
//! transactionsRoot (and its uncles against ommersHash). Against the mainnet
//! accumulator, segments are committed as checked, with
//! [`AnchorKind::PreMergeAccumulator`], and link by hash to whatever comes
//! next: the checked scan of the first post-merge block links its walk to
//! the hash of block 15,537,393.
//!
//! Where the range follows a segment without a stored header (unchecked or
//! bundled history), the header before the range is needed to record the
//! cutoff witness across the junction: from the file itself, or at an
//! epoch's first block from the previous epoch's file ([`scan_dir`],
//! [`scan_file_after`]). It must hash to the first block's parentHash.

use crate::error::{Error, Result};
use crate::scan::{boundaries, ingested, ScanConfig, ScanReport};
use crate::store::{AnchorKind, Commit, IngestedLog, Segment, SegmentMode, SegmentSink, SegmentStats};
use ethverify::alloy_eips::eip2718::{Decodable2718, Encodable2718};
use ethverify::alloy_primitives::{b256, keccak256};
use ethverify::alloy_rlp;
use ethverify::{bloom_proves_absence, verify_chain, verify_receipts, Bytes, Header, ReceiptEnvelope, B256, U256};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Blocks per epoch.
pub const EPOCH_SIZE: u64 = 8192;
/// The first proof-of-stake block: era1 files hold the blocks before it.
pub const MERGE_BLOCK: u64 = 15_537_394;
/// Pre-merge epochs: 0 to 1,896.
pub const PRE_MERGE_EPOCHS: usize = 1897;
/// The most epochs the accumulator's list can hold.
const MAX_HISTORICAL_EPOCHS: usize = 2048;
/// EIP-7643's root of the pre-merge accumulator.
pub const MAINNET_ACCUMULATOR_ROOT: B256 = b256!("0xec8e040fd6c557b41ca8ddd38f7e9d58a9281918dc92bdb72342a38fb085e701");

/// Ethereum's pre-merge accumulator: EIP-7643's 1,897 epoch roots, epoch 0
/// first (see the module's documentation for the sources they were checked
/// against). Hard-coded: parsed from `pre_merge_epochs.txt` when the crate
/// compiles (a `static` evaluated at compile time), and a file that is not
/// exactly 1,897 lowercase `0x` roots fails the build.
pub static PRE_MERGE_EPOCH_ROOTS: [B256; PRE_MERGE_EPOCHS] = parse_epoch_roots(include_str!("pre_merge_epochs.txt"));

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("pre_merge_epochs.txt: a character that is not lowercase hex"),
    }
}

/// One `0x` root per line, nothing else (CR before LF tolerated).
const fn parse_epoch_roots(text: &str) -> [B256; PRE_MERGE_EPOCHS] {
    let b = text.as_bytes();
    let mut out = [B256::ZERO; PRE_MERGE_EPOCHS];
    let mut i = 0;
    let mut n = 0;
    while n < PRE_MERGE_EPOCHS {
        assert!(i + 66 <= b.len() && b[i] == b'0' && b[i + 1] == b'x', "pre_merge_epochs.txt: a root expected");
        let mut root = [0u8; 32];
        let mut k = 0;
        while k < 32 {
            root[k] = (hex_nibble(b[i + 2 + 2 * k]) << 4) | hex_nibble(b[i + 3 + 2 * k]);
            k += 1;
        }
        out[n] = B256::new(root);
        n += 1;
        i += 66;
        if i < b.len() && b[i] == b'\r' {
            i += 1;
        }
        assert!(i == b.len() || b[i] == b'\n', "pre_merge_epochs.txt: one root per line");
        if i < b.len() {
            i += 1;
        }
    }
    assert!(i == b.len(), "pre_merge_epochs.txt: more than 1,897 roots");
    out
}

const TYPE_VERSION: [u8; 2] = [0x65, 0x32];
const TYPE_HEADER: [u8; 2] = [0x03, 0x00];
const TYPE_BODY: [u8; 2] = [0x04, 0x00];
const TYPE_RECEIPTS: [u8; 2] = [0x05, 0x00];
const TYPE_TOTAL_DIFFICULTY: [u8; 2] = [0x06, 0x00];
const TYPE_ACCUMULATOR: [u8; 2] = [0x07, 0x00];
const TYPE_BLOCK_INDEX: [u8; 2] = [0x66, 0x32];

/// The largest header RLP accepted.
const MAX_HEADER: usize = 64 * 1024;
/// The largest body RLP accepted: a 30M-gas block of zero calldata is 7.5 MB.
const MAX_BODY: usize = 32 * 1024 * 1024;
/// The largest receipts RLP accepted: about one byte per gas at most.
const MAX_RECEIPTS: usize = 64 * 1024 * 1024;
/// Snappy framing never expands data by more than this, plus a few bytes a chunk.
const FRAME_SLACK: usize = 1024 * 1024;

fn sha256_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

/// The zero subtree roots of SSZ merkleization, depth 0 to `n`.
fn zero_hashes(n: usize) -> Vec<[u8; 32]> {
    let mut z = vec![[0u8; 32]];
    for i in 0..n {
        z.push(sha256_pair(&z[i], &z[i]));
    }
    z
}

/// SSZ `merkleize(chunks, limit)` for a power-of-two `limit` of at least
/// as many chunks: each level pads an odd layer with that level's zero
/// subtree.
fn merkleize(chunks: &[[u8; 32]], limit: usize) -> [u8; 32] {
    let depth = limit.trailing_zeros() as usize;
    let zero = zero_hashes(depth);
    if chunks.is_empty() {
        return zero[depth];
    }
    let mut layer: Vec<[u8; 32]> = chunks.to_vec();
    for z in zero.iter().take(depth) {
        if layer.len() % 2 == 1 {
            layer.push(*z);
        }
        layer = layer.chunks(2).map(|p| sha256_pair(&p[0], &p[1])).collect();
    }
    layer[0]
}

fn length_chunk(n: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&n.to_le_bytes());
    c
}

fn mix_in_length(root: [u8; 32], n: u64) -> [u8; 32] {
    sha256_pair(&root, &length_chunk(n))
}

/// One HeaderRecord of the accumulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderRecord {
    /// keccak256 of the header.
    pub block_hash: B256,
    /// The chain's total difficulty through the block.
    pub total_difficulty: U256,
}

impl HeaderRecord {
    fn td_chunk(&self) -> [u8; 32] {
        self.total_difficulty.to_le_bytes::<32>()
    }

    /// `hash_tree_root(HeaderRecord)`.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        sha256_pair(&self.block_hash.0, &self.td_chunk())
    }
}

/// `hash_tree_root(List[HeaderRecord, 8192])`.
#[must_use]
pub fn epoch_root(records: &[HeaderRecord]) -> B256 {
    let roots: Vec<[u8; 32]> = records.iter().map(HeaderRecord::root).collect();
    B256::from(mix_in_length(merkleize(&roots, EPOCH_SIZE as usize), records.len() as u64))
}

/// The Merkle proof of record `index`'s block hash in an epoch's list:
/// its total difficulty, 13 siblings up the tree, and the list's length,
/// from the leaf up (Portal's `BlockProofHistoricalHashesAccumulator`).
///
/// # Panics
///
/// If `index` is not a record of `records`.
#[must_use]
pub fn record_proof(records: &[HeaderRecord], index: usize) -> [B256; 15] {
    assert!(index < records.len(), "a record of the list");
    let depth = EPOCH_SIZE.trailing_zeros() as usize;
    let zero = zero_hashes(depth);
    let mut proof = [B256::ZERO; 15];
    proof[0] = B256::from(records[index].td_chunk());
    let mut layer: Vec<[u8; 32]> = records.iter().map(HeaderRecord::root).collect();
    let mut i = index;
    for (level, z) in zero.iter().enumerate().take(depth) {
        let sibling = i ^ 1;
        proof[1 + level] = B256::from(layer.get(sibling).copied().unwrap_or(*z));
        if layer.len() % 2 == 1 {
            layer.push(*z);
        }
        layer = layer.chunks(2).map(|p| sha256_pair(&p[0], &p[1])).collect();
        i /= 2;
    }
    proof[14] = B256::from(length_chunk(records.len() as u64));
    proof
}

/// Whether `proof` proves `record` at `index` of the epoch list whose root
/// is `root`.
#[must_use]
pub fn verify_record_proof(root: B256, index: u64, record: &HeaderRecord, proof: &[B256; 15]) -> bool {
    if index >= EPOCH_SIZE || proof[0].0 != record.td_chunk() {
        return false;
    }
    let mut node = sha256_pair(&record.block_hash.0, &proof[0].0);
    for level in 0..13 {
        node = if (index >> level) & 1 == 0 {
            sha256_pair(&node, &proof[1 + level].0)
        } else {
            sha256_pair(&proof[1 + level].0, &node)
        };
    }
    sha256_pair(&node, &proof[14].0) == root.0
}

/// A pre-merge accumulator (EIP-7643): one root per epoch. Only
/// [`PreMergeAccumulator::mainnet`], Ethereum's, authenticates history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreMergeAccumulator {
    epochs: Cow<'static, [B256]>,
}

impl PreMergeAccumulator {
    /// Ethereum's accumulator: [`PRE_MERGE_EPOCH_ROOTS`], whose
    /// root is [`MAINNET_ACCUMULATOR_ROOT`].
    #[must_use]
    pub fn mainnet() -> Self {
        PreMergeAccumulator { epochs: Cow::Borrowed(&PRE_MERGE_EPOCH_ROOTS) }
    }

    /// An accumulator from a caller's epoch roots, in order: a test
    /// network's, or a test's. Files checked against it are read and
    /// linked as usual, but unless the roots are exactly Ethereum's
    /// ([`PreMergeAccumulator::is_mainnet`]) [`scan_file`] commits their
    /// blocks as development-mode segments, never as checked ones.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for more roots than the list holds.
    pub fn from_epoch_roots(epochs: Vec<B256>) -> Result<Self> {
        if epochs.len() > MAX_HISTORICAL_EPOCHS {
            return Err(Error::Config("more epoch roots than the accumulator holds".into()));
        }
        Ok(PreMergeAccumulator { epochs: Cow::Owned(epochs) })
    }

    /// Whether this is Ethereum's accumulator: exactly the roots of
    /// [`PRE_MERGE_EPOCH_ROOTS`].
    #[must_use]
    pub fn is_mainnet(&self) -> bool {
        self.epochs[..] == PRE_MERGE_EPOCH_ROOTS[..]
    }

    /// `hash_tree_root(HistoricalHashesAccumulator)`, with an empty
    /// `current_epoch` (frozen at the merge).
    #[must_use]
    pub fn root(&self) -> B256 {
        let chunks: Vec<[u8; 32]> = self.epochs.iter().map(|r| r.0).collect();
        let historical = mix_in_length(merkleize(&chunks, MAX_HISTORICAL_EPOCHS), self.epochs.len() as u64);
        let current = mix_in_length(merkleize(&[], EPOCH_SIZE as usize), 0);
        B256::from(sha256_pair(&historical, &current))
    }

    /// The root of `epoch`, if it is a pre-merge epoch.
    #[must_use]
    pub fn epoch_root(&self, epoch: u64) -> Option<B256> {
        usize::try_from(epoch).ok().and_then(|e| self.epochs.get(e)).copied()
    }

    /// The number of blocks in `epoch` (8,192, or fewer in the last one).
    #[must_use]
    pub fn epoch_len(&self, epoch: u64) -> u64 {
        let start = epoch.saturating_mul(EPOCH_SIZE);
        EPOCH_SIZE.min(MERGE_BLOCK.saturating_sub(start))
    }
}

/// One block of an era1 file: its header, where its body and receipts are,
/// and its total difficulty.
#[derive(Debug, Clone)]
struct Entry {
    number: u64,
    header_rlp: Bytes,
    record: HeaderRecord,
    header_at: u64,
    body: (u64, u32),
    receipts: (u64, u32),
}

/// An era1 file, read strictly; nothing in it is authenticated yet.
#[derive(Debug, Clone)]
pub struct Era1File {
    path: PathBuf,
    entries: Vec<Entry>,
    accumulator: B256,
}

fn bad(path: &Path, what: impl std::fmt::Display) -> Error {
    Error::InputInvalid(format!("{}: era1: {what}", path.display()))
}

fn io_err(path: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |e| Error::store(format!("{}: {e}", path.display()))
}

/// Reads one e2store entry header: its type and length.
fn entry_header(r: &mut impl Read, path: &Path) -> Result<Option<([u8; 2], u32)>> {
    let mut h = [0u8; 8];
    let mut n = 0;
    while n < 8 {
        match r.read(&mut h[n..]).map_err(io_err(path))? {
            0 if n == 0 => return Ok(None),
            0 => return Err(bad(path, "a truncated entry header")),
            k => n += k,
        }
    }
    if h[6..] != [0, 0] {
        return Err(bad(path, "an entry with non-zero reserved bytes"));
    }
    Ok(Some(([h[0], h[1]], u32::from_le_bytes([h[2], h[3], h[4], h[5]]))))
}

fn read_exact(r: &mut impl Read, n: usize, path: &Path) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).map_err(|e| bad(path, format!("an entry cut short: {e}")))?;
    Ok(v)
}

/// Decompresses one snappy-framed entry, refusing more than `cap` bytes.
fn unsnap(data: &[u8], cap: usize, path: &Path, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    snap::read::FrameDecoder::new(data)
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| bad(path, format!("{what}: {e}")))?;
    if out.len() > cap {
        return Err(bad(path, format!("{what} larger than {cap} bytes")));
    }
    Ok(out)
}

/// Item 8 (the number) of header RLP of any fork, without decoding the rest.
fn header_number(rlp: &[u8]) -> std::result::Result<u64, String> {
    let mut buf = rlp;
    let head = alloy_rlp::Header::decode(&mut buf).map_err(|e| e.to_string())?;
    if !head.list || buf.len() != head.payload_length {
        return Err("not one RLP list".into());
    }
    for _ in 0..8 {
        alloy_rlp::Header::decode_bytes(&mut buf, false).map_err(|e| e.to_string())?;
    }
    <u64 as alloy_rlp::Decodable>::decode(&mut buf).map_err(|e| e.to_string())
}

impl Era1File {
    /// Reads an era1 file strictly (see the module's documentation): its
    /// headers and total difficulties are read and kept, its bodies and
    /// receipts located and read later, block by block.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on an I/O failure; [`Error::InputInvalid`] for any
    /// departure from the format.
    pub fn open(path: &Path) -> Result<Era1File> {
        let file = File::open(path).map_err(io_err(path))?;
        let len = file.metadata().map_err(io_err(path))?.len();
        let mut r = BufReader::with_capacity(1 << 20, file);
        let mut at = 0u64;
        let next = |r: &mut BufReader<File>, at: &mut u64| -> Result<Option<([u8; 2], u32, u64)>> {
            let start = *at;
            let Some((ty, n)) = entry_header(r, path)? else { return Ok(None) };
            *at = at
                .checked_add(8 + u64::from(n))
                .filter(|&e| e <= len)
                .ok_or_else(|| bad(path, "an entry past the end"))?;
            Ok(Some((ty, n, start)))
        };
        match next(&mut r, &mut at)? {
            Some((TYPE_VERSION, 0, _)) => {}
            _ => return Err(bad(path, "the first entry is not an empty Version")),
        }
        let mut entries: Vec<Entry> = Vec::new();
        let accumulator;
        loop {
            let (ty, n, start) = next(&mut r, &mut at)?.ok_or_else(|| bad(path, "no accumulator"))?;
            match ty {
                TYPE_HEADER => {
                    if entries.len() as u64 >= EPOCH_SIZE {
                        return Err(bad(path, "more than 8,192 blocks"));
                    }
                    if n as usize > MAX_HEADER + FRAME_SLACK {
                        return Err(bad(path, "a header entry too large"));
                    }
                    let header_rlp = unsnap(&read_exact(&mut r, n as usize, path)?, MAX_HEADER, path, "a header")?;
                    let number = header_number(&header_rlp).map_err(|e| bad(path, format!("a header: {e}")))?;
                    if let Some(prev) = entries.last() {
                        if prev.number.checked_add(1) != Some(number) {
                            return Err(bad(path, format!("block {number} after block {}", prev.number)));
                        }
                    }
                    let mut located = [(0u64, 0u32); 2];
                    for (i, (want, cap)) in [(TYPE_BODY, MAX_BODY), (TYPE_RECEIPTS, MAX_RECEIPTS)].iter().enumerate() {
                        let (ty, n, s) = next(&mut r, &mut at)?.ok_or_else(|| bad(path, "a block tuple cut short"))?;
                        if ty != *want || n as usize > cap + FRAME_SLACK {
                            return Err(bad(path, format!("block {number}: an unexpected or oversized entry")));
                        }
                        located[i] = (s + 8, n);
                        r.seek_relative(i64::from(n)).map_err(io_err(path))?;
                    }
                    let (ty, n, _) = next(&mut r, &mut at)?.ok_or_else(|| bad(path, "a block tuple cut short"))?;
                    if ty != TYPE_TOTAL_DIFFICULTY || n != 32 {
                        return Err(bad(path, format!("block {number}: no total difficulty")));
                    }
                    let td = U256::from_le_slice(&read_exact(&mut r, 32, path)?);
                    let block_hash = keccak256(&header_rlp);
                    entries.push(Entry {
                        number,
                        header_rlp: Bytes::from(header_rlp),
                        record: HeaderRecord { block_hash, total_difficulty: td },
                        header_at: start,
                        body: located[0],
                        receipts: located[1],
                    });
                }
                TYPE_ACCUMULATOR if n == 32 => {
                    accumulator = B256::from_slice(&read_exact(&mut r, 32, path)?);
                    break;
                }
                _ => return Err(bad(path, format!("an unexpected entry of type {ty:02x?}"))),
            }
        }
        if entries.is_empty() {
            return Err(bad(path, "no blocks"));
        }
        let (ty, n, index_at) = next(&mut r, &mut at)?.ok_or_else(|| bad(path, "no block index"))?;
        if ty != TYPE_BLOCK_INDEX || n as usize != 16 + 8 * entries.len() {
            return Err(bad(path, "the block index does not list every block"));
        }
        let index = read_exact(&mut r, n as usize, path)?;
        let word = |i: usize| u64::from_le_bytes(index[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        if word(0) != entries[0].number || word(entries.len() + 1) != entries.len() as u64 {
            return Err(bad(path, "the block index names another range"));
        }
        for (i, e) in entries.iter().enumerate() {
            let target = (index_at as i64).checked_add(word(i + 1) as i64);
            if target != Some(e.header_at as i64) {
                return Err(bad(path, format!("the block index misplaces block {}", e.number)));
            }
        }
        if at != len {
            return Err(bad(path, "bytes after the block index"));
        }
        Ok(Era1File { path: path.to_path_buf(), entries, accumulator })
    }

    /// The first block.
    #[must_use]
    pub fn start(&self) -> u64 {
        self.entries[0].number
    }

    /// The last block.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.entries[self.entries.len() - 1].number
    }

    /// The epoch of the first block.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.start() / EPOCH_SIZE
    }

    /// The accumulator entry: the root of the file's own records.
    #[must_use]
    pub fn accumulator(&self) -> B256 {
        self.accumulator
    }

    /// The records of the file's blocks, in order.
    #[must_use]
    pub fn records(&self) -> Vec<HeaderRecord> {
        self.entries.iter().map(|e| e.record).collect()
    }

    /// The header RLP of block `n`, if the file holds it.
    #[must_use]
    pub fn header_rlp(&self, n: u64) -> Option<&Bytes> {
        self.entry(n).map(|e| &e.header_rlp)
    }

    fn entry(&self, n: u64) -> Option<&Entry> {
        let i = n.checked_sub(self.start())?;
        self.entries.get(usize::try_from(i).ok()?)
    }

    /// Writes a copy of the file holding only blocks `[from, to]`, with the
    /// original accumulator entry: the shape of a test fixture, whose blocks
    /// verify with [`VerifiedEra1::verify_with_proofs`].
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for a range outside the file; [`Error::Store`] on
    /// an I/O failure.
    pub fn write_trimmed(&self, from: u64, to: u64, out: &Path) -> Result<()> {
        if from > to || from < self.start() || to > self.end() {
            return Err(Error::Config(format!("blocks {from}-{to} are not all in the file")));
        }
        let mut src = File::open(&self.path).map_err(io_err(&self.path))?;
        let mut w: Vec<u8> = Vec::new();
        let put = |w: &mut Vec<u8>, ty: [u8; 2], data: &[u8]| {
            w.extend_from_slice(&ty);
            w.extend_from_slice(&(data.len() as u32).to_le_bytes());
            w.extend_from_slice(&[0, 0]);
            w.extend_from_slice(data);
        };
        put(&mut w, TYPE_VERSION, &[]);
        let mut offsets = Vec::new();
        for n in from..=to {
            let e = self.entry(n).expect("in range");
            offsets.push(w.len() as u64);
            src.seek(SeekFrom::Start(e.header_at + 8)).map_err(io_err(&self.path))?;
            let header_len = e.body.0 - 8 - (e.header_at + 8);
            let raw = read_exact(&mut src, header_len as usize, &self.path)?;
            put(&mut w, TYPE_HEADER, &raw);
            for (ty, (at, len)) in [(TYPE_BODY, e.body), (TYPE_RECEIPTS, e.receipts)] {
                src.seek(SeekFrom::Start(at)).map_err(io_err(&self.path))?;
                put(&mut w, ty, &read_exact(&mut src, len as usize, &self.path)?);
            }
            put(&mut w, TYPE_TOTAL_DIFFICULTY, &e.record.td_chunk());
        }
        put(&mut w, TYPE_ACCUMULATOR, self.accumulator.as_slice());
        let index_at = w.len() as u64;
        let mut index = from.to_le_bytes().to_vec();
        for o in offsets {
            index.extend_from_slice(&((o as i64 - index_at as i64).to_le_bytes()));
        }
        index.extend_from_slice(&(to - from + 1).to_le_bytes());
        put(&mut w, TYPE_BLOCK_INDEX, &index);
        std::fs::write(out, w).map_err(io_err(out))
    }
}

/// An era1 file whose headers are authenticated by a pre-merge
/// accumulator: [`VerifiedEra1::verify`] for a whole epoch,
/// [`VerifiedEra1::verify_with_proofs`] for part of one. Ethereum's history
/// only when that accumulator was Ethereum's ([`VerifiedEra1::is_mainnet`]).
#[derive(Debug, Clone)]
pub struct VerifiedEra1 {
    file: Era1File,
    /// The authenticated block hash at the file's last block.
    anchor: (u64, B256),
    /// Whether the accumulator was [`PreMergeAccumulator::mainnet`].
    mainnet: bool,
}

impl VerifiedEra1 {
    /// Checks a file holding a whole pre-merge epoch: its records must hash
    /// to its accumulator entry and to the epoch's root.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] when the file is not that epoch's, or not
    /// whole: the file's fault, never a schema pause.
    pub fn verify(file: Era1File, acc: &PreMergeAccumulator) -> Result<Self> {
        let epoch = file.epoch();
        let refuse = |why: String| Error::Unavailable { what: format!("era1 epoch {epoch}"), attempts: vec![why] };
        let expected = acc.epoch_root(epoch).ok_or_else(|| refuse("not a pre-merge epoch".into()))?;
        if file.start() != epoch * EPOCH_SIZE || file.entries.len() as u64 != acc.epoch_len(epoch) {
            return Err(refuse(format!("the file holds blocks {}-{}, not the whole epoch", file.start(), file.end())));
        }
        let root = epoch_root(&file.records());
        if root != file.accumulator || root != expected {
            return Err(refuse(format!(
                "its records hash to {root}; its accumulator entry is {}, the epoch's root {expected}",
                file.accumulator
            )));
        }
        let anchor = (file.end(), file.entries[file.entries.len() - 1].record.block_hash);
        Ok(VerifiedEra1 { file, anchor, mainnet: acc.is_mainnet() })
    }

    /// Checks a file holding part of a pre-merge epoch: each of its blocks
    /// must come with a proof of its record to the epoch's root
    /// ([`record_proof`]), in the file's order.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] for a missing or failing proof.
    pub fn verify_with_proofs(file: Era1File, acc: &PreMergeAccumulator, proofs: &[[B256; 15]]) -> Result<Self> {
        let epoch = file.epoch();
        let refuse = |why: String| Error::Unavailable { what: format!("era1 epoch {epoch}"), attempts: vec![why] };
        let root = acc.epoch_root(epoch).ok_or_else(|| refuse("not a pre-merge epoch".into()))?;
        if file.end() / EPOCH_SIZE != epoch || proofs.len() != file.entries.len() {
            return Err(refuse("one proof per block, within one epoch".into()));
        }
        for (e, proof) in file.entries.iter().zip(proofs) {
            if !verify_record_proof(root, e.number % EPOCH_SIZE, &e.record, proof) {
                return Err(refuse(format!("block {}: its record does not prove to the epoch's root", e.number)));
            }
        }
        let anchor = (file.end(), file.entries[file.entries.len() - 1].record.block_hash);
        Ok(VerifiedEra1 { file, anchor, mainnet: acc.is_mainnet() })
    }

    /// The file.
    #[must_use]
    pub fn file(&self) -> &Era1File {
        &self.file
    }

    /// Whether the file was checked against Ethereum's accumulator, so that
    /// its blocks are Ethereum's: only then are its segments checked ones.
    #[must_use]
    pub fn is_mainnet(&self) -> bool {
        self.mainnet
    }

    /// The mode and anchor kind of the segments scanned from the file.
    fn segment_kind(&self) -> (SegmentMode, AnchorKind) {
        if self.mainnet {
            (SegmentMode::Checked, AnchorKind::PreMergeAccumulator)
        } else {
            (SegmentMode::UncheckedHistory, AnchorKind::None)
        }
    }

    /// The authenticated header of block `n`, decoded under `cfg`'s
    /// schedule (with its horizon).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for a block outside the file; a schema pause for
    /// a header the schedule does not decode (before London).
    pub fn header(&self, n: u64, cfg: &ScanConfig) -> Result<Header> {
        let e = self.file.entry(n).ok_or_else(|| Error::Config(format!("block {n} is not in the file")))?;
        Header::decode_linked(&e.header_rlp, &cfg.schedule, e.record.block_hash).map_err(|e| Error::verify(None, e))
    }
}

/// The items of an RLP list's payload: each item's whole encoding and, for
/// a string, its content. Every length is checked against what is left.
/// One RLP item: its whole encoding and, for a string, its content.
type RlpItem<'a> = (&'a [u8], Option<&'a [u8]>);

fn rlp_items(mut payload: &[u8]) -> std::result::Result<Vec<RlpItem<'_>>, String> {
    let mut out = Vec::new();
    while !payload.is_empty() {
        let before = payload;
        let h = alloy_rlp::Header::decode(&mut payload).map_err(|e| e.to_string())?;
        if h.payload_length > payload.len() {
            return Err("an RLP item longer than its list".into());
        }
        let head_len = before.len() - payload.len();
        let whole = &before[..head_len + h.payload_length];
        out.push((whole, (!h.list).then(|| &payload[..h.payload_length])));
        payload = &payload[h.payload_length..];
    }
    Ok(out)
}

/// The payload of `rlp`, which must be exactly one RLP list.
fn list_payload(rlp: &[u8]) -> std::result::Result<&[u8], String> {
    let mut buf = rlp;
    let h = alloy_rlp::Header::decode(&mut buf).map_err(|e| e.to_string())?;
    if !h.list || buf.len() != h.payload_length {
        return Err("not exactly one RLP list".into());
    }
    Ok(buf)
}

/// The transactions of a body `rlp([transactions, uncles])`, each in its
/// EIP-2718 encoding (a legacy transaction is its RLP list, a typed one
/// the content of its string), after checking the uncles against
/// `ommers_hash`.
fn body_transactions(body: &[u8], ommers_hash: B256) -> std::result::Result<Vec<Bytes>, String> {
    let parts = rlp_items(list_payload(body).map_err(|e| format!("the body: {e}"))?)?;
    let [(txs, None), (uncles, None)] = parts.as_slice() else {
        return Err("the body is not [transactions, uncles]".into());
    };
    if keccak256(uncles) != ommers_hash {
        return Err("the uncles do not hash to ommersHash".into());
    }
    Ok(rlp_items(list_payload(txs)?)?
        .into_iter()
        .map(|(whole, content)| Bytes::copy_from_slice(content.unwrap_or(whole)))
        .collect())
}

/// The receipts of `rlp([receipt, ...])`, each in its consensus encoding
/// (a legacy receipt as its RLP list, a typed one as a string holding type
/// and payload); each must re-encode to its own bytes.
fn receipts_of(rlp: &[u8]) -> std::result::Result<Vec<ReceiptEnvelope>, String> {
    let mut out = Vec::new();
    for (whole, content) in rlp_items(list_payload(rlp)?)? {
        let encoded = content.unwrap_or(whole);
        let mut slice = encoded;
        let r = ReceiptEnvelope::decode_2718(&mut slice).map_err(|e| e.to_string())?;
        if !slice.is_empty() || r.encoded_2718() != encoded {
            return Err("a receipt that does not re-encode to its own bytes".into());
        }
        out.push(r);
    }
    Ok(out)
}

/// Scans blocks `[from, to]` of a verified era1 file and commits them to
/// `sink`: as checked segments anchored by the pre-merge accumulator when
/// the file was verified against Ethereum's, as development-mode segments
/// otherwise. When the sink holds commits, `from` must follow the last one
/// and block `from - 1`'s hash must be the last commit's. Every header is
/// linked to its successor's parentHash.
///
/// # Errors
///
/// [`Error::Config`] for a range outside the file or one that does not
/// follow the sink; [`Error::Verify`] for headers that do not link;
/// [`Error::Unavailable`] for a body or receipts that do not match their
/// authenticated header (the file's fault); a schema pause for an
/// authenticated block the schedule does not decode.
pub fn scan_file(
    sink: &mut dyn SegmentSink,
    era: &VerifiedEra1,
    cfg: &ScanConfig,
    from: u64,
    to: u64,
) -> Result<ScanReport> {
    scan_file_after(sink, era, cfg, from, to, None)
}

/// [`scan_file`], with the RLP of block `from - 1`'s header from elsewhere
/// (another era1 file, or a server): needed only when `from` is the file's
/// first block and the sink's last commit holds no header (unchecked or
/// bundled history), to record the cutoff witness across that junction.
/// The header must hash to block `from`'s parentHash.
///
/// # Errors
///
/// As [`scan_file`], and [`Error::Verify`] for a header `before` that is
/// not block `from - 1`'s.
pub fn scan_file_after(
    sink: &mut dyn SegmentSink,
    era: &VerifiedEra1,
    cfg: &ScanConfig,
    from: u64,
    to: u64,
    before: Option<&[u8]>,
) -> Result<ScanReport> {
    let started = Instant::now();
    let file = &era.file;
    if from > to || from < file.start() || to > file.end() {
        return Err(Error::Config(format!("blocks {from}-{to} are not all in {}", file.path.display())));
    }
    let (mode, anchor_kind) = era.segment_kind();
    let mut prev_hash = None;
    let mut prev_header = None;
    if let Some(c) = sink.last_commit() {
        if c.to().checked_add(1) != Some(from) {
            return Err(Error::Config(format!("the sink ends at {}, the scan starts at {from}", c.to())));
        }
        prev_hash = Some(c.to_hash());
        if !c.last_header_rlp().is_empty() {
            prev_header = Some(
                Header::decode_linked(c.last_header_rlp(), &cfg.schedule, c.to_hash())
                    .map_err(|e| Error::store(format!("the last commit's header: {e}")))?,
            );
        }
    }
    if prev_header.is_none() && from > file.start() {
        prev_header = Some(era.header(from - 1, cfg)?);
    }
    if let Some(rlp) = before {
        // Authenticated by the hash the first block's header names.
        let parent = era.header(from, cfg)?.parent_hash();
        let h = Header::decode_linked(rlp, &cfg.schedule, parent).map_err(|e| Error::verify(None, e))?;
        if h.number().checked_add(1) != Some(from) {
            return Err(Error::verify(
                None,
                ethverify::Error::NumberNotConsecutive { previous: h.number(), number: from },
            ));
        }
        prev_header.get_or_insert(h);
    }
    let mut addresses = cfg.addresses.clone();
    addresses.sort();
    addresses.dedup();
    let mut reader = BufReader::with_capacity(1 << 20, File::open(&file.path).map_err(io_err(&file.path))?);
    let mut report = ScanReport { from, to, ..Default::default() };
    let s = cfg.segment_blocks.max(1);
    let mut a = from;
    loop {
        let b = a.saturating_add(s - 1).min(to);
        // The header before the segment, when known, then the segment's.
        let mut chain = Vec::new();
        chain.extend(prev_header.take());
        let offset = chain.len();
        for n in a..=b {
            chain.push(era.header(n, cfg)?);
        }
        let headers = &chain[offset..];
        let first_parent = headers[0].parent_hash();
        if prev_hash.is_some_and(|h| h != first_parent) {
            return Err(Error::store(format!("block {a} does not follow the previous segment")));
        }
        // Proven one by one against the accumulator, and linked: each
        // header hashes to its successor's parentHash.
        let last_hash = headers[headers.len() - 1].hash();
        verify_chain(&chain, &cfg.schedule, last_hash).map_err(|e| Error::verify(None, e))?;
        let mut stats = SegmentStats { blocks: headers.len() as u64, ..Default::default() };
        let mut logs: Vec<IngestedLog> = Vec::new();
        for h in headers {
            if bloom_proves_absence(h, &addresses) {
                stats.bloom_skipped += 1;
                continue;
            }
            stats.receipt_blocks += 1;
            let e = file.entry(h.number()).expect("in the file");
            let refuse = |why: String| Error::Unavailable {
                what: format!("block {} from {}", h.number(), file.path.display()),
                attempts: vec![why],
            };
            let raw = read_at(&mut reader, e.receipts, &file.path)?;
            stats.receipt_json_bytes += raw.len() as u64;
            let receipts = receipts_of(&unsnap(&raw, MAX_RECEIPTS, &file.path, "receipts")?)
                .map_err(|why| refuse(format!("receipts: {why}")))?;
            stats.receipt_rlp_bytes += receipts.iter().map(Encodable2718::encode_2718_len).sum::<usize>() as u64;
            let verified = verify_receipts(h, &receipts, &addresses).map_err(|e| Error::verify(None, e))?;
            if !verified.needs_transactions() {
                continue;
            }
            stats.tx_blocks += 1;
            let body = unsnap(&read_at(&mut reader, e.body, &file.path)?, MAX_BODY, &file.path, "a body")?;
            let txs = body_transactions(&body, h.fields().ommers_hash).map_err(|why| refuse(format!("body: {why}")))?;
            let found = verified.into_logs(Some(&txs)).map_err(|e| Error::verify(None, e))?;
            logs.extend(found.into_iter().map(|l| ingested(l, h.timestamp())));
        }
        stats.logs = logs.len() as u64;
        let found = boundaries(None, &chain)?;
        let last = headers.last().expect("a segment has headers");
        sink.commit(Segment {
            commit: Commit {
                mode,
                from: a,
                to: b,
                from_parent_hash: first_parent,
                to_hash: last.hash(),
                to_timestamp: last.timestamp(),
                anchor: era.anchor,
                anchor_kind,
                addresses: addresses.clone(),
                schedule: crate::scan::stamped_schedule(&cfg.schedule, last.timestamp()),
                stats,
                last_header_rlp: last.rlp().clone(),
            },
            logs,
            boundaries: found.clone(),
        })?;
        report.stats = report.stats.add(&stats);
        report.boundaries.extend(found);
        prev_hash = Some(last.hash());
        prev_header = chain.pop();
        if b == to {
            break;
        }
        a = b + 1;
    }
    report.elapsed = started.elapsed();
    Ok(report)
}

fn read_at(r: &mut BufReader<File>, (at, len): (u64, u32), path: &Path) -> Result<Vec<u8>> {
    r.seek(SeekFrom::Start(at)).map_err(io_err(path))?;
    read_exact(r, len as usize, path)
}

/// The file of `epoch` in `dir`: `mainnet-EEEEE-xxxxxxxx.era1`, where the
/// eight hex digits are the start of the epoch's root. The name is only a
/// hint; [`VerifiedEra1::verify`] checks the content.
///
/// # Errors
///
/// [`Error::Unavailable`] when `dir` has no such file.
pub fn find_epoch_file(dir: &Path, epoch: u64, acc: &PreMergeAccumulator) -> Result<PathBuf> {
    let root = acc.epoch_root(epoch).ok_or_else(|| Error::Config(format!("epoch {epoch} is not pre-merge")))?;
    let name = format!("mainnet-{epoch:05}-{}.era1", crate::beacon::hex(&root.0[..4]));
    let path = dir.join(&name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(Error::Unavailable {
            what: format!("era1 epoch {epoch}"),
            attempts: vec![format!("no {}", path.display())],
        })
    }
}

/// The RLP of block `first - 1`'s header from the previous epoch's file in
/// `dir`, when the scan of an epoch from its first block follows a commit
/// that holds no header: the junction whose cutoff witness needs it.
/// [`scan_file_after`] checks it against the first block's parentHash.
fn junction_header(
    sink: &dyn SegmentSink,
    dir: &Path,
    acc: &PreMergeAccumulator,
    era: &VerifiedEra1,
    first: u64,
) -> Result<Option<Bytes>> {
    let headerless = sink.last_commit().is_some_and(|c| c.last_header_rlp().is_empty());
    if !headerless || first != era.file.start() || first == 0 {
        return Ok(None);
    }
    let before = first - 1;
    let file = Era1File::open(&find_epoch_file(dir, before / EPOCH_SIZE, acc)?)?;
    file.header_rlp(before).cloned().map(Some).ok_or_else(|| Error::Unavailable {
        what: format!("the header of block {before}"),
        attempts: vec![format!("{} does not hold it", file.path.display())],
    })
}

/// Scans blocks `[from, to]` (all before the merge) from the era1 files in
/// `dir`, epoch by epoch, each verified whole against the accumulator.
/// Where the range follows a commit without a stored header and starts an
/// epoch, the previous epoch's file must be in `dir` too: its last header
/// gives the cutoff witness across the junction.
///
/// # Errors
///
/// As [`scan_file`], and [`Error::Unavailable`] for a missing or failing
/// file.
pub fn scan_dir(
    sink: &mut dyn SegmentSink,
    dir: &Path,
    acc: &PreMergeAccumulator,
    cfg: &ScanConfig,
    from: u64,
    to: u64,
    progress: &mut dyn FnMut(&ScanReport),
) -> Result<ScanReport> {
    if from > to || to >= MERGE_BLOCK {
        return Err(Error::Config(format!("blocks {from}-{to} are not all before the merge")));
    }
    let started = Instant::now();
    let mut total = ScanReport { from, to, ..Default::default() };
    for epoch in from / EPOCH_SIZE..=to / EPOCH_SIZE {
        let era = VerifiedEra1::verify(Era1File::open(&find_epoch_file(dir, epoch, acc)?)?, acc)?;
        let (a, b) = (from.max(era.file.start()), to.min(era.file.end()));
        let before = junction_header(sink, dir, acc, &era, a)?;
        let r = scan_file_after(sink, &era, cfg, a, b, before.as_ref().map(|h| &h[..]))?;
        progress(&r);
        total.stats = total.stats.add(&r.stats);
        total.boundaries.extend(r.boundaries);
    }
    total.elapsed = started.elapsed();
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_carried_epoch_roots_hash_to_eip_7643s_root() {
        let acc = PreMergeAccumulator::mainnet();
        assert_eq!(acc.root(), MAINNET_ACCUMULATOR_ROOT);
        assert!(acc.is_mainnet());
        assert_eq!(acc.epoch_len(0), 8192);
        assert_eq!(acc.epoch_len(1896), 5362);
        // The first and last roots, as EIP-7643 lists them.
        assert_eq!(
            PRE_MERGE_EPOCH_ROOTS[0],
            b256!("0x5ec1ffb8c3b146f42606c74ced973dc16ec5a107c0345858c343fc94780b4218")
        );
        assert_eq!(
            acc.epoch_root(1630).unwrap(),
            "0xd52d9f3e99b17ef53cb1045db3488f149feb348547eaaa57f54bf7aaf6d18957".parse::<B256>().unwrap()
        );
        assert!(acc.epoch_root(1897).is_none());
        // The same roots given by a caller are Ethereum's.
        assert!(PreMergeAccumulator::from_epoch_roots(PRE_MERGE_EPOCH_ROOTS.to_vec()).unwrap().is_mainnet());
        // One root changed: the accumulator no longer matches, and is not
        // Ethereum's.
        let mut epochs = PRE_MERGE_EPOCH_ROOTS.to_vec();
        epochs[1630].0[31] ^= 1;
        let other = PreMergeAccumulator::from_epoch_roots(epochs).unwrap();
        assert_ne!(other.root(), MAINNET_ACCUMULATOR_ROOT);
        assert!(!other.is_mainnet());
        assert!(!PreMergeAccumulator::from_epoch_roots(PRE_MERGE_EPOCH_ROOTS[..1631].to_vec()).unwrap().is_mainnet());
    }

    #[test]
    fn the_constant_parses_strictly() {
        let one = "0x5ec1ffb8c3b146f42606c74ced973dc16ec5a107c0345858c343fc94780b4218";
        let text: String = (0..PRE_MERGE_EPOCHS).map(|_| format!("{one}\r\n")).collect();
        assert_eq!(parse_epoch_roots(&text)[1896], PRE_MERGE_EPOCH_ROOTS[0]);
        let caught = |t: String| std::panic::catch_unwind(|| parse_epoch_roots(&t)).is_err();
        assert!(caught(text.replace('c', "C")), "uppercase");
        assert!(caught(format!("{text}{one}\n")), "one root too many");
        assert!(caught(text[..text.len() - 68].to_string()), "one root too few");
    }

    #[test]
    fn record_proofs_verify_against_the_list_root() {
        let records: Vec<HeaderRecord> = (0..37u64)
            .map(|i| HeaderRecord {
                block_hash: B256::from(U256::from(i * 7 + 1)),
                total_difficulty: U256::from(1_000_000u64 + i),
            })
            .collect();
        let root = epoch_root(&records);
        for i in [0usize, 1, 17, 35, 36] {
            let proof = record_proof(&records, i);
            assert!(verify_record_proof(root, i as u64, &records[i], &proof), "{i}");
            assert!(!verify_record_proof(root, i as u64 ^ 1, &records[i], &proof), "{i} at another index");
            let mut other = records[i];
            other.total_difficulty += U256::from(1u8);
            assert!(!verify_record_proof(root, i as u64, &other, &proof), "{i} with another difficulty");
        }
        // The empty list's root is the zero subtree with length 0.
        assert_eq!(epoch_root(&[]).0, mix_in_length(zero_hashes(13)[13], 0));
    }
}
