//! API-only recovery after enabling the index or losing a local file.
//! Walk the finalized chain backwards once, never on an HTTP read. Merge
//! undo records between applications and check both reconstructed trees
//! against the actual applying block before a profile can be read.

use super::{decode, stores, Block, Diff, Known, Point, Schedule, State, StateCommitment, Store, B32};
use crate::store::{BlockInfo, BlockRecord, Retained};
use chain_block::codec::SEC_SYSTEM;
use chain_exec::daily::TdhDailyApply;
use chain_state::keys;
use std::time::{Duration, Instant};

const MAX_HEIGHTS: usize = 10_000;
const MAX_JOURNALS: usize = 256 << 20;
const MAX_ITEM: usize = 16 << 20;
const MAX_WRITES: usize = 500_000;

pub(in crate::engine) struct Path {
    chain: Vec<BlockInfo>,
    files: Box<dyn Retained>,
    schedule: Schedule,
    state: State,
}

impl Path {
    /// Capture only links, file positions and a shared fork during startup.
    /// The oldest source needed for the two deltas is day N-2.
    pub(in crate::engine) fn capture(store: &impl Store, schedule: &Schedule, day: u32) -> Option<Self> {
        let tip = store.finalized()?;
        let mut root = tip.root;
        let mut chain = Vec::new();
        let until = Instant::now() + Duration::from_secs(1);
        for height in (1..=tip.height).rev().take(MAX_HEIGHTS) {
            if Instant::now() >= until {
                return None;
            }
            let Some(Known::Valid(info)) = store.known(&root) else { break };
            if info.height != height || info.root != root || info.day < day.saturating_sub(2) {
                break;
            }
            root = info.parent;
            chain.push(info);
        }
        let files = store.retained(&chain, None, until)?;
        Some(Self { chain, files, schedule: schedule.clone(), state: store.finalized_state().fork() })
    }

    fn application(&self, info: &BlockInfo, item: &TdhDailyApply) -> Option<(BlockRecord, B32)> {
        let (record, bytes) = self.files.block(info, MAX_ITEM).ok()??;
        let block = Block::decode(&bytes).ok()?;
        let h = &block.header;
        let rules = self.schedule.rules_at(info.slot)?;
        if record.info() != *info
            || (h.slot, h.height, h.parent_root, h.block_root()) != (info.slot, info.height, info.parent, info.root)
            || (h.network_id, h.rule_version) != (rules.network_id, rules.version)
            || !block.body.section(SEC_SYSTEM)?.items.contains(&item.system_item())
        {
            return None;
        }
        Point::contents(&block, None, &self.schedule).ok()?;
        Some((record, h.state_commitment))
    }

    /// A saved source is admissible only on the path to this actual
    /// finalized root. This also excludes a valid same-height sibling.
    pub(in crate::engine) fn accepts(
        &self,
        root: &B32,
        slot: u64,
        fields: &StateCommitment,
        item: &TdhDailyApply,
    ) -> bool {
        let Some(info) = self.chain.iter().find(|i| i.root == *root) else { return false };
        info.slot == slot
            && info.height == fields.height
            && self.schedule.slot_start_ms(slot) == Some(fields.native_time)
            && self
                .schedule
                .rules_at(slot)
                .is_some_and(|r| (r.network_id, r.version) == (fields.network_id, fields.rule_version))
            && self.application(info, item).is_some_and(|(_, hash)| hash == fields.hash())
    }

    /// Visit only requested application blocks, newest first. An unavailable
    /// older ancestor does not invalidate a newer, already verified day.
    pub(in crate::engine) fn recover(
        &self,
        items: &[TdhDailyApply],
        mut target: impl FnMut(&TdhDailyApply, State, BlockInfo, StateCommitment),
    ) -> Option<()> {
        let mut undo = Diff::new();
        let mut state = self.state.fork();
        let mut left = MAX_JOURNALS;
        let mut remaining = items.iter().peekable();
        for info in &self.chain {
            let Some(item) = remaining.peek() else { break };
            let journal = self.files.journal(&info.root, left.min(MAX_ITEM)).ok()??;
            left = left.checked_sub(journal.len())?;
            let (raw, _) = stores::split(&journal, &self.schedule, info.slot)?;
            let (_, writes) = decode(raw)?;
            if writes.get(&keys::tdh_day(item.cycle_day)) == Some(&None) {
                let (record, expected) = self.application(info, item)?;
                state.apply(&undo).ok()?;
                undo.clear();
                let fields = record.beside.finalized_commitment(&state, &self.schedule, info.slot, info.height).ok()?;
                if fields.hash() != expected {
                    return None;
                }
                target(item, state.fork(), *info, fields);
                remaining.next();
            }
            // An older write's undo value takes precedence for the same key.
            undo.extend(writes);
            if undo.len() > MAX_WRITES {
                return None;
            }
        }
        remaining.next().is_none().then_some(())
    }
}
