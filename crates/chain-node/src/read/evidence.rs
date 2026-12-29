//! A short page on one selected ancestry. The record is durable. Blocks
//! above it, including the tip, may change between requests.

use std::time::{Duration, Instant};

use chain_block::codec::Block;
use chain_block::finalized::Record;
use chain_tx::block::SignedBlockHeader;
use chain_tx::hash::B32;

pub use crate::engine::history::export::{Snapshot, SnapshotError, SnapshotRequest};

use super::ChainRead;
use crate::engine::Engine;
use crate::store::index::MARK_EVERY;
use crate::store::{Known, Store};

pub const PAGE_BYTES: usize = 1024 * 1024;
const MAX_BLOCKS: u64 = 16;

pub struct Page {
    pub record: Vec<u8>,
    pub tip_height: u64,
    pub tip_root: B32,
    pub blocks: Vec<Vec<u8>>,
}

fn last(from: u64, limit: u64, tip: u64) -> Option<u64> {
    if from == 0 || !(1..=MAX_BLOCKS).contains(&limit) {
        return None;
    }
    Some(from.checked_add(limit - 1)?.min(tip))
}

impl Page {
    /// Structural checks shared by the API and command, off the driver
    /// thread. Consumers still need to verify the chain from a trusted
    /// parent, including signatures, body roots, execution and finality.
    pub fn checked(&self, from: u64, limit: u64) -> Option<Record> {
        let end = last(from, limit, self.tip_height)?;
        let r = Record::decode(&self.record)?;
        let finalized = r.header.height;
        if finalized == 0
            || finalized > self.tip_height
            || (finalized == self.tip_height && r.root != self.tip_root)
            || self.blocks.len() as u64 != end.saturating_sub(from - 1)
        {
            return None;
        }
        let mut left = PAGE_BYTES;
        let mut previous = None;
        for (height, bytes) in (from..=end).zip(&self.blocks) {
            left = left.checked_sub(bytes.len())?;
            let block = Block::decode(bytes).ok()?;
            let h = block.header;
            let root = h.block_root();
            if h.height != height
                || h.network_id != r.header.network_id
                || h.body_bytes as usize != block.body.encoded_len()
                || previous.is_some_and(|(parent, slot)| h.parent_root != parent || h.slot <= slot)
                || (height == finalized && h != r.header)
                || (height < finalized && h.slot >= r.header.slot)
                || (height > finalized && h.slot <= r.header.slot)
                || (height - 1 == finalized && h.parent_root != r.root)
                || (height == finalized - 1 && root != r.header.parent_root)
                || (height == self.tip_height && root != self.tip_root)
            {
                return None;
            }
            previous = Some((root, h.slot));
        }
        Some(r)
    }
}

/// One read-only driver command. Check the deadline before every store
/// read and after the last one. It cannot interrupt a file read in flight.
pub(super) fn page<S: Store, P: Clone + Ord + core::fmt::Debug>(
    engine: &Engine<S, P>,
    read: &ChainRead,
    from: u64,
    limit: u64,
    expires: Instant,
) -> Option<Page> {
    let until = expires.min(Instant::now() + Duration::from_millis(50));
    let tip = read.head;
    let base = read.finalized;
    let end = last(from, limit, tip.height)?;
    let tree = engine.tree();
    if Instant::now() >= until
        || tree.head() != tip.root
        || tree.base().root != base.root
        || tree.base().height != base.height
        || tip.height < base.height
        || base.height == 0
    {
        return None;
    }
    let store = engine.store();
    let Known::Valid(head) = store.known(&tip.root)? else { return None };
    if (head.height, head.slot, head.root) != (tip.height, tip.slot, tip.root) {
        return None;
    }

    // A single finalized index mark, or the selected head. Never scan
    // siblings or the list of pending blocks. Drop the lock before I/O.
    let (top, mut root) = if end <= base.height {
        let ix = read.index.try_read().ok()?;
        if ix.is_poisoned() || ix.final_tip() != Some((base.height, base.root)) {
            return None;
        }
        ix.walk_from(end)?
    } else {
        (tip.height, tip.root)
    };
    if top.checked_sub(end)? > MARK_EVERY || Instant::now() >= until {
        return None;
    }
    let record = engine.read_finalized_record(Some(PAGE_BYTES)).ok()??;
    if record.root != base.root || record.header.height != base.height || record.header.slot != base.slot {
        return None;
    }
    let mut blocks = Vec::new();
    let mut left = PAGE_BYTES;
    for height in (from..=top).rev() {
        if Instant::now() >= until
            || (height == base.height && root != base.root)
            || (height > base.height && !read.above_final.contains(&root))
        {
            return None;
        }
        let Known::Valid(info) = store.known(&root)? else { return None };
        if info.height != height || info.root != root {
            return None;
        }
        if height <= end {
            let bytes = store.bounded_block(&root, left).ok()??;
            left = left.checked_sub(bytes.len())?;
            // The CE block starts with two u16s. Decode just its signed
            // header here. The API checks the full encoding off this thread.
            let h = SignedBlockHeader::read(&mut chain_tx::schema::Reader::new(bytes.get(4..)?)).ok()?;
            if h.block_root() != root || h.parent_root != info.parent || h.slot != info.slot || h.height != height {
                return None;
            }
            blocks.push(bytes);
        }
        root = info.parent;
    }
    blocks.reverse();
    (Instant::now() < until).then(|| Page {
        record: record.encode(),
        tip_height: tip.height,
        tip_root: tip.root,
        blocks,
    })
}
