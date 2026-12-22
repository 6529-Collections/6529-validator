//! Stand-ins for what P61 move 2 brings to chain-tx with the bundle codec
//! (core-v2, from tx-move2 draft A): `BundleChunks`, `bundle_chunks`,
//! `chunk_hash`, `list_root`, `bundle_id`, `bundle_max_bytes` and
//! `Rules::seats`. Their signatures are chain-tx's, so the swap is to
//! delete this module's bodies and re-export chain-tx's. Until then they
//! are tested against 8.9's `transport` vectors and 8.5's two sizes.

use chain_tx::hash::{keccak256, Abi, B32};
use chain_tx::rules::Rules;

/// A chunk's size: a bundle's bytes split into these, the last shorter.
pub const CHUNK_BYTES: u64 = 16_384;

/// The most chunks a bundle has.
pub const MAX_CHUNKS: u64 = 64;

/// A bundle's chunks, their hashes, part 0 (`uint16 count` and the hashes
/// in order) and its id, `chunkRoot` (6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleChunks<'a> {
    pub chunks: Vec<&'a [u8]>,
    pub hashes: Vec<B32>,
    pub part0: Vec<u8>,
    pub root: B32,
}

/// `raw`'s chunks, or None past 65,535 of them, which part 0's uint16
/// count can't hold.
pub fn bundle_chunks(raw: &[u8]) -> Option<BundleChunks<'_>> {
    let chunks: Vec<&[u8]> = raw.chunks(CHUNK_BYTES as usize).collect();
    let count = u16::try_from(chunks.len()).ok()?;
    let hashes: Vec<B32> = chunks.iter().map(|c| chunk_hash(c)).collect();
    let part0 = [count.to_be_bytes().to_vec(), hashes.concat()].concat();
    let root = list_root(&part0);
    Some(BundleChunks { chunks, hashes, part0, root })
}

/// `H("6529.EvidenceFetchChunk.v1", bytes32 keccak256(chunk))`.
pub fn chunk_hash(chunk: &[u8]) -> B32 {
    Abi::tagged("6529.EvidenceFetchChunk.v1").bytes32(&keccak256(chunk)).hash()
}

/// `H("6529.EvidenceFetchList.v1", bytes32 keccak256(part0))`: the
/// chunkRoot a fetch asks by.
pub fn list_root(part0: &[u8]) -> B32 {
    Abi::tagged("6529.EvidenceFetchList.v1").bytes32(&keccak256(part0)).hash()
}

/// A bundle's one id, inline or fetched: its chunkRoot.
pub fn bundle_id(raw: &[u8]) -> Option<B32> {
    bundle_chunks(raw).map(|c| c.root)
}

/// A slot's seats, `ceil(maxRosterKeys / slotsPerEpoch)`: chain-tx's
/// `Rules::seats`.
pub fn seats(rules: &Rules) -> u64 {
    u64::from(rules.max_roster_keys).div_ceil(u64::from(rules.slots_per_epoch.max(1)))
}

/// The largest valid EvidenceBundle under `rules` (8.5): 355,726 bytes at
/// the launch values and 384,566 at 3.2's seats edge.
pub fn bundle_max_bytes(rules: &Rules) -> u64 {
    let (bits, seats) = ((i128::from(rules.max_roster_keys) + 7) / 8, seats(rules) as i128);
    let description = (4 + bits) + (4 + 6) + (4 + 34 * (seats - 1));
    let native = (4 + bits) + (4 + 6 * seats) + 4;
    let total = 4 + 32 + (152 + 96 + 4 + description) + (152 + 96 + 4 + native) + 4 + 164 * (seats - 1);
    u64::try_from(total).unwrap_or(0)
}
