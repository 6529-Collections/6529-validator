//! The checks an answer passes before sync takes anything from it. Each
//! reads only the answer and what was asked, so a failure is the answering
//! peer's alone.

use std::collections::BTreeSet;

use chain_tx::hash::B32;

use super::{Block, Cfg, Status, MAX_ANSWER_BLOCKS, MAX_ANSWER_BYTES};

/// The bounds every blocks answer keeps (CHAIN-SPEC 3.5): at most 64
/// blocks, 1 MiB of them, and each block at most the block cap.
fn bounded(blocks: &[Block], cfg: &Cfg) -> Result<(), &'static str> {
    if blocks.len() > MAX_ANSWER_BLOCKS {
        return Err("more than 64 blocks");
    }
    if blocks.iter().any(|b| b.raw.len() > cfg.max_block_bytes) {
        return Err("a block past the block cap");
    }
    let bytes = blocks.iter().map(|b| b.raw.len()).fold(0usize, usize::saturating_add);
    if bytes > MAX_ANSWER_BYTES {
        return Err("more than 1 MiB of blocks");
    }
    Ok(())
}

/// A range answer for `[from, from + count)`: within the bounds, every
/// block's slot in the range, and the blocks a chain in slot order, each
/// the next one's parent. Its first block's parent is before the range,
/// which only the engine can check.
pub fn check_range(blocks: &[Block], from: u64, count: u16, cfg: &Cfg) -> Result<(), &'static str> {
    bounded(blocks, cfg)?;
    let end = from.saturating_add(u64::from(count));
    if blocks.iter().any(|b| b.slot < from || b.slot >= end) {
        return Err("a block outside the range");
    }
    for w in blocks.windows(2) {
        if w[1].slot <= w[0].slot || w[1].parent != w[0].root {
            return Err("blocks that don't link");
        }
    }
    Ok(())
}

/// A by-root answer: within the bounds, and each block one of the roots
/// asked, once. A root left out is one the peer doesn't hold.
pub fn check_roots(blocks: &[Block], asked: &[B32], cfg: &Cfg) -> Result<(), &'static str> {
    bounded(blocks, cfg)?;
    let asked: BTreeSet<&B32> = asked.iter().collect();
    let mut seen = BTreeSet::new();
    for b in blocks {
        if !asked.contains(&b.root) {
            return Err("a block it wasn't asked for");
        }
        if !seen.insert(b.root) {
            return Err("a block twice");
        }
    }
    Ok(())
}

/// A chain-status answer: a finalized block no later than the head, an
/// oldest body no later than the head, a head no later than the slot after
/// this node's clock's, and a finalized epoch at least two before that
/// slot's, `next_epoch`, or 0: a checkpoint of epoch e finalizes, realized,
/// in epoch e + 2 at the soonest (8.8: a block's unrealized checkpoints
/// count once the clock has left its epoch). The slot of slack is the head
/// check's.
pub fn check_status(s: &Status, now_slot: u64, next_epoch: u64) -> Result<(), &'static str> {
    if s.finalized_slot > s.head_slot {
        return Err("a finalized block after the head");
    }
    if s.oldest_body_slot > s.head_slot {
        return Err("an oldest body after the head");
    }
    if s.head_slot > now_slot.saturating_add(1) {
        return Err("a head from the future");
    }
    if s.finalized_epoch > 0 && s.finalized_epoch.saturating_add(2) > next_epoch {
        return Err("a finalized epoch the clock can't have reached");
    }
    Ok(())
}
