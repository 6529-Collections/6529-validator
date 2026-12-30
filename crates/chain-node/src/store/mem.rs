//! The store in memory: the [`Store`] interface without files, for the
//! engine's tests. Every call answers as the disk store does; a write is
//! durable and atomic trivially, as nothing outlives the value. It never
//! poisons and its open repairs nothing.

use std::collections::BTreeMap;

use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::Lists;
use chain_state::state::{check_entry, Diff};
use chain_state::State;
use chain_tx::hash::B32;

use super::{
    AnchorRecord, Blob, BlockInfo, BlockRecord, Finalized, InvalidRecord, Known, Log, LogRead, OpenReport, Store,
    StoreError, TdhChunk, TdhList, Tops,
};
use crate::sm::forkchoice::Saved;
use chain_block::frame::Beside;

/// Everything a store holds, in memory.
#[derive(Debug, Default)]
pub struct MemStore {
    opened: OpenReport,
    anchor: Option<AnchorRecord>,
    valid: BTreeMap<B32, (BlockRecord, Vec<u8>)>,
    invalid: BTreeMap<B32, InvalidRecord>,
    finalized: Option<Finalized>,
    state: State,
    sealed: std::collections::BTreeSet<u32>,
    rosters: BTreeMap<(u32, B32), Vec<RosterEntry>>,
    tops: Tops,
    tdh: BTreeMap<(u32, B32), Lists>,
    /// Retired TDH lists: what the disk store reads from disk.
    retired: BTreeMap<(u32, B32), Lists>,
    certs: BTreeMap<u64, Vec<u8>>,
    saved: Option<Saved>,
    blobs: BTreeMap<Blob, Vec<u8>>,
    history: BTreeMap<B32, Vec<u8>>,
    history_rosters: BTreeMap<(u32, B32), Vec<RosterEntry>>,
    logs: BTreeMap<Log, Vec<Vec<u8>>>,
}

impl MemStore {
    /// An empty store, as a new folder opens.
    pub fn new() -> MemStore {
        MemStore::default()
    }

    /// Everything the store holds, copied, the state by `State::fork`:
    /// what a crash at this point would leave on disk, for the driver's
    /// crash tests.
    pub fn fork(&self) -> MemStore {
        MemStore {
            opened: self.opened.clone(),
            anchor: self.anchor,
            valid: self.valid.clone(),
            invalid: self.invalid.clone(),
            finalized: self.finalized,
            state: self.state.fork(),
            sealed: self.sealed.clone(),
            rosters: self.rosters.clone(),
            tops: self.tops.clone(),
            tdh: self.tdh.clone(),
            retired: self.retired.clone(),
            certs: self.certs.clone(),
            saved: self.saved.clone(),
            blobs: self.blobs.clone(),
            history: self.history.clone(),
            history_rosters: self.history_rosters.clone(),
            logs: self.logs.clone(),
        }
    }

    /// The TDH lists kept under `key`, held or retired.
    fn kept_tdh(&self, key: (u32, B32)) -> Option<&Lists> {
        self.tdh.get(&key).or_else(|| self.retired.get(&key))
    }
}

/// Keeps `value` under `key` in `map`: the same value again is `Ok`,
/// another is refused.
fn put_once<K: Ord, V: PartialEq + Clone>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: &V,
    why: &'static str,
) -> Result<(), StoreError> {
    match map.get(&key) {
        Some(held) if held == value => Ok(()),
        Some(_) => Err(StoreError::Refused(why)),
        None => {
            map.insert(key, value.clone());
            Ok(())
        }
    }
}

impl super::Retained for MemStore {
    fn block(&self, info: &BlockInfo, budget: usize) -> Result<Option<(BlockRecord, Vec<u8>)>, StoreError> {
        Ok(self.valid.get(&info.root).filter(|(_, bytes)| bytes.len() <= budget).cloned())
    }

    fn journal(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.history.get(root).filter(|bytes| bytes.len() <= budget).cloned())
    }

    fn list(&self, day: u32, root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError> {
        Ok(self.rosters.get(&(day, *root)).cloned())
    }
}

impl Store for MemStore {
    fn retained(
        &self,
        path: &[BlockInfo],
        day: Option<u32>,
        until: std::time::Instant,
    ) -> Option<Box<dyn super::Retained>> {
        // A test store has no files to reopen. Copy only the requested
        // path and day's lists, with the same limit across competing forks.
        let mut copy = Self::new();
        let mut left = 32usize * 1024 * 1024;
        for info in path {
            if std::time::Instant::now() >= until {
                return None;
            }
            let record = self.valid.get(&info.root)?;
            left = left.checked_sub(record.1.len())?;
            copy.valid.insert(info.root, record.clone());
            if let Some(buf) = self.history.get(&info.root) {
                left = left.checked_sub(buf.len())?;
                copy.history.insert(info.root, buf.clone());
            }
        }
        if let Some(day) = day {
            let mut left = chain_tx::consensus::MAX_ROSTER_KEYS as usize;
            for lists in [&self.rosters, &self.history_rosters] {
                for (&k, rows) in lists.range((day, [0; 32])..=(day, [255; 32])) {
                    if std::time::Instant::now() >= until {
                        return None;
                    }
                    if let std::collections::btree_map::Entry::Vacant(slot) = copy.rosters.entry(k) {
                        left = left.checked_sub(rows.len().max(1))?;
                        slot.insert(rows.clone());
                    }
                }
            }
        }
        Some(Box::new(copy))
    }

    fn put_history_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError> {
        self.history_rosters.insert((day, *root), entries.to_vec());
        Ok(())
    }

    fn history_roster(&self, day: u32, root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError> {
        Ok(self.history_rosters.get(&(day, *root)).cloned())
    }

    fn put_history(&mut self, root: &B32, bytes: &[u8]) -> Result<(), StoreError> {
        self.history.insert(*root, bytes.to_vec());
        Ok(())
    }

    fn history(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.history.get(root).cloned())
    }

    fn opened(&self) -> &OpenReport {
        &self.opened
    }

    fn anchor(&self) -> Option<AnchorRecord> {
        self.anchor
    }

    fn put_anchor(&mut self, anchor: AnchorRecord) -> Result<(), StoreError> {
        match self.anchor {
            Some(held) if held == anchor => Ok(()),
            Some(_) => Err(StoreError::Refused("another anchor than the store's")),
            None => {
                self.anchor = Some(anchor);
                Ok(())
            }
        }
    }

    fn put_block(&mut self, record: &BlockRecord, bytes: &[u8]) -> Result<(), StoreError> {
        if self.sealed.contains(&record.day) {
            return Err(StoreError::Sealed(record.day));
        }
        match self.invalid.get(&record.root) {
            // An older release's verdict for the rule version alone: the
            // valid record takes its place (Store::put_block).
            Some(r) if r.judged_again() => {
                self.invalid.remove(&record.root);
            }
            Some(_) => return Err(StoreError::Refused("a block the store holds as invalid")),
            None => {}
        }
        match self.valid.get(&record.root) {
            Some((held, b)) if held == record && b == bytes => Ok(()),
            Some(_) => Err(StoreError::Refused("other bytes or another record under a held root")),
            None => {
                self.valid.insert(record.root, (record.clone(), bytes.to_vec()));
                Ok(())
            }
        }
    }

    fn put_invalid(&mut self, record: &InvalidRecord) -> Result<(), StoreError> {
        if self.sealed.contains(&record.day) {
            return Err(StoreError::Sealed(record.day));
        }
        if self.valid.contains_key(&record.root) {
            return Err(StoreError::Refused("a block the store holds as valid"));
        }
        put_once(&mut self.invalid, record.root, record, "another invalid record under a held root")
    }

    fn known(&self, root: &B32) -> Option<Known> {
        if let Some((r, _)) = self.valid.get(root) {
            return Some(Known::Valid(r.info()));
        }
        self.invalid.get(root).map(|r| Known::Invalid(*r))
    }

    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.valid.get(root).map(|(_, b)| b.clone()))
    }

    fn bounded_block(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.valid.get(root).filter(|(_, b)| b.len() <= budget).map(|(_, b)| b.clone()))
    }

    fn roots_at(&self, slot: u64) -> Vec<B32> {
        self.valid.values().filter(|(r, _)| r.slot == slot).map(|(r, _)| r.root).collect()
    }

    fn roots_of_day(&self, day: u32) -> Vec<B32> {
        let mut out: Vec<(u64, B32)> =
            self.valid.values().filter(|(r, _)| r.day == day).map(|(r, _)| (r.slot, r.root)).collect();
        out.sort_unstable();
        out.into_iter().map(|(_, root)| root).collect()
    }

    fn beside(&self, root: &B32) -> Result<Option<Beside>, StoreError> {
        Ok(self.valid.get(root).map(|(r, _)| r.beside.clone()))
    }

    fn valid_above(&self, slot: u64) -> Vec<BlockInfo> {
        let mut out: Vec<BlockInfo> =
            self.valid.values().filter(|(r, _)| r.slot > slot).map(|(r, _)| r.info()).collect();
        out.sort_unstable_by_key(|r| (r.slot, r.root));
        out
    }

    fn finalized(&self) -> Option<Finalized> {
        self.finalized
    }

    fn finalized_state(&self) -> &State {
        &self.state
    }

    fn commit_finalized(&mut self, root: &B32, height: u64, diff: &Diff) -> Result<(), StoreError> {
        let Some((record, _)) = self.valid.get(root) else {
            return Err(StoreError::Refused("a commit of a block the store doesn't hold as valid"));
        };
        if record.height != height {
            return Err(StoreError::Refused("a commit at another height than its block's"));
        }
        match self.finalized {
            None if height != 0 => return Err(StoreError::Refused("a first commit that isn't the anchor's")),
            Some(f) if (record.parent, height) != (f.root, f.height + 1) => {
                return Err(StoreError::Refused("a commit of a block that isn't the finalized block's child"));
            }
            _ => {}
        }
        for (k, v) in diff {
            check_entry(k, v.as_deref()).map_err(|e| StoreError::State(chain_state::store::StoreError::State(e)))?;
        }
        self.state.apply(diff).map_err(|e| StoreError::State(chain_state::store::StoreError::State(e)))?;
        self.finalized = Some(Finalized { height, root: *root });
        Ok(())
    }

    fn seal(&mut self, day: u32) -> Result<(), StoreError> {
        self.sealed.insert(day);
        Ok(())
    }

    fn is_sealed(&self, day: u32) -> bool {
        self.sealed.contains(&day)
    }

    fn scrub(&self, day: u32) -> Result<(), StoreError> {
        match self.sealed.contains(&day) {
            true => Ok(()),
            false => Err(StoreError::Refused("a scrub of a day not sealed")),
        }
    }

    fn put_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError> {
        put_once(&mut self.rosters, (day, *root), &entries.to_vec(), "another roster list under a held (day, root)")?;
        self.tops.note(day, root, entries);
        Ok(())
    }

    fn roster(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.rosters.get(&(day, *root)).map(Vec::as_slice)
    }

    fn drop_roster(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        self.rosters.remove(&(day, *root));
        self.tops.forget(day, root);
        Ok(())
    }

    fn rosters(&self) -> Vec<(u32, B32)> {
        self.rosters.keys().copied().collect()
    }

    fn roster_weighted(&self, day: u32, root: &B32, point: u64) -> Option<RosterEntry> {
        let i = self.tops.weighted(day, root, point)?;
        self.roster(day, root)?.get(i).copied()
    }

    fn roster_at(&self, day: u32, top: &B32) -> Option<B32> {
        self.tops.root(day, top)
    }

    fn put_tdh(&mut self, day: u32, root: &B32, lists: &Lists) -> Result<(), StoreError> {
        const WHY: &str = "other TDH lists under a kept (day, root)";
        if TdhList::lens(lists).is_none() {
            return Err(StoreError::Refused("a TDH list above a day's uint32 count"));
        }
        match self.retired.get(&(day, *root)) {
            Some(held) if held == lists => Ok(()),
            Some(_) => Err(StoreError::Refused(WHY)),
            None => put_once(&mut self.tdh, (day, *root), lists, WHY),
        }
    }

    fn tdh(&self, day: u32, root: &B32) -> Option<&Lists> {
        self.tdh.get(&(day, *root))
    }

    fn drop_tdh(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        self.tdh.remove(&(day, *root));
        self.retired.remove(&(day, *root));
        Ok(())
    }

    fn tdh_days(&self) -> Vec<(u32, B32)> {
        self.tdh.keys().copied().collect()
    }

    fn retire_tdh(&mut self, day: u32, root: &B32) -> Result<bool, StoreError> {
        if let Some(lists) = self.tdh.remove(&(day, *root)) {
            self.retired.insert((day, *root), lists);
        }
        Ok(self.retired.contains_key(&(day, *root)))
    }

    fn tdh_lens(&self, day: u32, root: &B32) -> Result<Option<[u32; 4]>, StoreError> {
        Ok(self.kept_tdh((day, *root)).and_then(TdhList::lens))
    }

    fn tdh_chunk(&self, day: u32, root: &B32, list: TdhList, i: u32) -> Result<Option<TdhChunk>, StoreError> {
        Ok(self.kept_tdh((day, *root)).and_then(|l| TdhChunk::of(l, list, i)))
    }

    fn tdh_read(&self, day: u32, root: &B32) -> Result<Option<Lists>, StoreError> {
        Ok(self.kept_tdh((day, *root)).cloned())
    }

    fn tdh_kept(&self) -> Vec<(u32, B32)> {
        let mut kept: Vec<(u32, B32)> = self.tdh.keys().chain(self.retired.keys()).copied().collect();
        kept.sort_unstable();
        kept
    }

    fn put_cert(&mut self, epoch: u64, bytes: &[u8]) -> Result<(), StoreError> {
        put_once(&mut self.certs, epoch, &bytes.to_vec(), "another certificate for a held epoch")
    }

    fn cert(&self, epoch: u64) -> Option<Vec<u8>> {
        self.certs.get(&epoch).cloned()
    }

    fn certs(&self) -> Vec<u64> {
        self.certs.keys().copied().collect()
    }

    fn put_saved(&mut self, saved: &Saved) -> Result<(), StoreError> {
        let marks = match (&saved.marks, &self.saved) {
            (None, Some(last)) => last.marks.clone(),
            (marks, _) => marks.clone(),
        };
        self.saved = Some(Saved { marks, ..saved.clone() });
        Ok(())
    }

    fn saved(&self) -> Option<Saved> {
        self.saved.clone()
    }

    fn put_blob(&mut self, blob: Blob, bytes: &[u8]) -> Result<(), StoreError> {
        self.blobs.insert(blob, bytes.to_vec());
        Ok(())
    }

    fn blob(&self, blob: Blob) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.blobs.get(&blob).cloned())
    }

    fn delete_blob(&mut self, blob: Blob) -> Result<(), StoreError> {
        self.blobs.remove(&blob);
        Ok(())
    }

    fn blobs(&self) -> Vec<Blob> {
        self.blobs.keys().copied().collect()
    }

    fn append(&mut self, log: Log, record: &[u8]) -> Result<(), StoreError> {
        self.logs.entry(log).or_default().push(record.to_vec());
        Ok(())
    }

    fn read_log(&self, log: Log) -> Result<LogRead, StoreError> {
        Ok(LogRead { records: self.logs.get(&log).cloned().unwrap_or_default(), cut_bytes: 0 })
    }

    fn delete_log(&mut self, log: Log) -> Result<(), StoreError> {
        self.logs.remove(&log);
        Ok(())
    }

    fn logs(&self) -> Vec<Log> {
        self.logs.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::contract;

    #[test]
    fn the_memory_store_keeps_the_contract() {
        contract::all(&mut MemStore::new);
    }
}
