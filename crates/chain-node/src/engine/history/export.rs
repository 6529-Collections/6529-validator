//! Open an exact block on the selected branch. The driver keeps only
//! the root links and a fork of the last committed state for this read.
//! A separate reader checks each journal against its parent header.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_exec::consensus::{roster::verify_list, RosterEntry};
use chain_state::{state::StateWrite, TreeProof};
use chain_tx::{block::HEADER_VERSION, consensus::MAX_ROSTER_KEYS, schedule::schedule_root};

use super::{
    check_entry, decode, keys, stores, typed, Block, Known, Point, Schedule, State, StateCommitment, StateProof, Store,
    TxResult, B32,
};
use crate::engine::{tree::HeadWatch, Engine};
use crate::read::{evidence::PAGE_BYTES, ChainRead};
use crate::store::{AnchorRecord, BlockInfo, Retained};
use SnapshotError::{Pruned, Unavailable};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub height: u64,
    pub root: B32,
    pub keys: Vec<Vec<u8>>,
    /// Include this day's complete list, checked against its requested Roster key.
    pub day: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub anchor: AnchorRecord,
    pub block: Vec<u8>,
    pub words: [B32; 18],
    pub proofs: Vec<Vec<u8>>,
    pub roster: Vec<RosterEntry>,
    pub results: Vec<TxResult>,
    /// The transaction history frontier in the list's canonical encoding.
    pub history: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Pruned,
    Unavailable,
}

const MAX_HEIGHTS: u64 = 4096;
const MAX_BYTES: usize = 32 * PAGE_BYTES;
const RESULT_BYTES: usize = 32 + 2 + 4 + 16 + 8;

struct Pending {
    fields: StateCommitment,
    results: Vec<TxResult>,
    proofs: Vec<TreeProof>,
}

pub(crate) struct Plan {
    anchor: AnchorRecord,
    request: SnapshotRequest,
    schedule: Arc<Schedule>,
    head: HeadWatch,
    path: Vec<BlockInfo>,
    state: State,
    pending: Option<Pending>,
    files: Box<dyn Retained>,
    expires: Instant,
}

impl SnapshotRequest {
    fn check(&self) -> Result<(), SnapshotError> {
        if self.height == 0
            || self.keys.len() > 4
            || self.keys.iter().enumerate().any(|(i, k)| check_entry(k, None).is_err() || self.keys[..i].contains(k))
            || self.day.is_some_and(|day| !self.keys.contains(&keys::roster(day)))
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

impl Plan {
    pub(crate) fn capture<S: Store, P: Clone + Ord + core::fmt::Debug>(
        engine: &Engine<S, P>,
        read: &ChainRead,
        request: SnapshotRequest,
        expires: Instant,
    ) -> Result<Self, SnapshotError> {
        let tree = engine.tree();
        let base = tree.base();
        // A slot tick may project the next checkpoint before an executed
        // block has recorded it. Apply the finalized record's head check.
        let cp =
            typed::get::<super::Finality, _>(tree.head_state(), &keys::finality()).map_err(|_| Unavailable)?.finalized;
        let Known::Valid(info) = engine.store().known(&read.head.root).ok_or(Unavailable)? else {
            return Err(Unavailable);
        };
        if base.height == 0
            || cp.epoch == 0
            || cp.root != base.root
            || engine.sched().epoch_first_slot(cp.epoch).is_none_or(|slot| base.slot > slot)
            || tree.head() != read.head.root
            || (info.root, info.height, info.slot) != (read.head.root, read.head.height, read.head.slot)
            || (base.root, base.height, base.slot) != (read.finalized.root, read.finalized.height, read.finalized.slot)
            || request.height > read.head.height
            || (request.height > base.height && !read.above_final.contains(&request.root))
            || read.schedule.entries() != engine.sched().entries()
        {
            return Err(Unavailable);
        }
        let until = expires.min(Instant::now() + Duration::from_millis(10));
        Self::selected(tree, engine.store(), read.schedule.clone(), request, until, expires)
    }

    pub(super) fn selected(
        tree: &super::Tree,
        store: &impl Store,
        schedule: Arc<Schedule>,
        request: SnapshotRequest,
        until: Instant,
        expires: Instant,
    ) -> Result<Self, SnapshotError> {
        request.check()?;
        let base = tree.base();
        let f = store.finalized().ok_or(Unavailable)?;
        if (base.root, base.height) != (f.root, f.height)
            || base.state.is_witness()
            || base.state.roots() != store.finalized_state().roots()
            || Instant::now() >= until
        {
            return Err(Unavailable);
        }
        let anchor = store.anchor().ok_or(Unavailable)?;
        let mut path = Vec::new();
        let pending = if request.height > base.height {
            // The prepared trees of an executed block already support
            // proofs. Never clone a pending block's unbounded write set.
            let mut h = tree.get(&tree.head()).ok_or(Unavailable)?;
            if h.record.height.saturating_sub(request.height) >= MAX_HEIGHTS {
                return Err(Unavailable);
            }
            while h.record.height > request.height {
                if Instant::now() >= until {
                    return Err(Unavailable);
                }
                let parent = tree.get(&h.record.parent).ok_or(Unavailable)?;
                if parent.record.height != h.record.height - 1 {
                    return Err(Unavailable);
                }
                h = parent;
            }
            let a = &h.applied;
            if h.record.height != request.height
                || h.record.root != request.root
                || h.header.block_root() != request.root
                || a.results.len() > PAGE_BYTES / RESULT_BYTES
                || a.prepared.roots() != (a.commitment.app_state_root, a.commitment.registration_root)
            {
                return Err(Unavailable);
            }
            path.push(h.record.info());
            let proofs =
                request.keys.iter().map(|k| a.prepared.prove(k).map_err(|_| Unavailable)).collect::<Result<_, _>>()?;
            Some(Pending { fields: a.commitment.clone(), results: a.results.clone(), proofs })
        } else {
            if base.height - request.height >= MAX_HEIGHTS {
                return Err(Unavailable);
            }
            let mut id = base.root;
            for height in (request.height..=base.height).rev() {
                if Instant::now() >= until {
                    return Err(Unavailable);
                }
                let Known::Valid(info) = store.known(&id).ok_or(Pruned)? else { return Err(Unavailable) };
                if info.root != id || info.height != height || (height == request.height && id != request.root) {
                    return Err(Unavailable);
                }
                id = info.parent;
                path.push(info);
            }
            None
        };
        let files = store.retained(&path, request.day, until).ok_or(Unavailable)?;
        if Instant::now() >= until {
            return Err(Unavailable);
        }
        Ok(Self {
            anchor,
            request,
            schedule,
            head: tree.watch_head(),
            path,
            state: base.state.fork(),
            pending,
            files,
            expires,
        })
    }

    fn current(&self) -> Result<(), SnapshotError> {
        if self.head.current() && Instant::now() < self.expires {
            Ok(())
        } else {
            Err(Unavailable)
        }
    }

    fn list(&self, day: u32, proofs: &[TreeProof]) -> Result<Vec<RosterEntry>, SnapshotError> {
        let key = keys::roster(day);
        let proof = proofs.iter().find(|p| p.state_key == key).ok_or(Unavailable)?;
        let record =
            typed::from_value::<typed::Roster>(proof.value.as_deref().ok_or(Unavailable)?).map_err(|_| Unavailable)?;
        if record.keys == 0 || record.keys > MAX_ROSTER_KEYS {
            return Err(Unavailable);
        }
        self.current()?;
        let rows = self.files.list(day, &record.roster_root).map_err(|_| Unavailable)?.ok_or(Pruned)?;
        if rows.len() != record.keys as usize {
            return Err(Unavailable);
        }
        verify_list(day, &record, &rows).map_err(|_| Unavailable)?;
        Ok(rows)
    }

    pub(crate) fn finish(mut self) -> Result<Snapshot, SnapshotError> {
        let mut budget = MAX_BYTES;
        let mut previous = None;
        for info in &self.path {
            self.current()?;
            let (record, bytes) =
                self.files.block(info, budget.min(PAGE_BYTES)).map_err(|_| Unavailable)?.ok_or(Pruned)?;
            budget = budget.checked_sub(bytes.len()).ok_or(Unavailable)?;
            let block = Block::decode(&bytes).map_err(|_| Unavailable)?;
            let h = &block.header;
            let rules = self.schedule.rules_at(h.slot).ok_or(Unavailable)?;
            if record.info() != *info
                || (h.height, h.slot, h.parent_root, h.block_root()) != (info.height, info.slot, info.parent, info.root)
                || (h.network_id, h.rule_version) != (rules.network_id, rules.version)
                || previous.is_some_and(|slot| slot <= h.slot)
                || record.beside.history.len() != h.height
            {
                return Err(Unavailable);
            }
            previous = Some(h.slot);
            let Pending { fields, proofs, results } = if let Some(pending) = self.pending.take() {
                pending
            } else {
                let fields = record
                    .beside
                    .finalized_commitment(&self.state, &self.schedule, h.slot, h.height)
                    .map_err(|_| Unavailable)?;
                if fields.hash() != h.state_commitment {
                    return Err(Unavailable);
                }
                self.current()?;
                let (results, undo) = if h.rule_version >= 19 {
                    let buf = self
                        .files
                        .journal(&info.root, budget.min(PAGE_BYTES))
                        .map_err(|_| Unavailable)?
                        .ok_or(Pruned)?;
                    budget = budget.checked_sub(buf.len()).ok_or(Unavailable)?;
                    let (raw, _) = stores::split(&buf, &self.schedule, h.slot).ok_or(Unavailable)?;
                    decode(raw).ok_or(Unavailable)?
                } else {
                    // Earlier blocks have no undo or result journal.
                    if info.height != self.request.height || h.results_root != super::results_root(&[]) {
                        return Err(Pruned);
                    }
                    (Vec::new(), Default::default())
                };
                if info.height != self.request.height {
                    if super::results_root(&results) != h.results_root {
                        return Err(Unavailable);
                    }
                    // A short file can still contain many writes. Stop
                    // between keys. Only this reader owns the scratch fork.
                    for (k, value) in undo {
                        self.current()?;
                        match value {
                            Some(v) => self.state.set(&k, v),
                            None => self.state.delete(&k),
                        }
                        .map_err(|_| Unavailable)?;
                    }
                    continue;
                }
                let proofs = self
                    .request
                    .keys
                    .iter()
                    .map(|k| self.state.prove(k).map_err(|_| Unavailable))
                    .collect::<Result<_, _>>()?;
                Pending { fields, results, proofs }
            };
            if (h.height, info.root) != (self.request.height, self.request.root)
                || (fields.height, fields.network_id, fields.rule_version) != (h.height, h.network_id, h.rule_version)
                || self.schedule.slot_start_ms(h.slot) != Some(fields.native_time)
                || self.schedule.epoch(h.slot) != Some(fields.epoch)
                || fields.hash() != h.state_commitment
                || fields.rule_schedule_root != schedule_root(self.schedule.activated(h.slot))
                || fields.tx_history_acc != record.beside.history.root()
                || results.len() > PAGE_BYTES / RESULT_BYTES
                || proofs.len() != self.request.keys.len()
            {
                return Err(Unavailable);
            }
            Point::contents(&block, Some(&results), &self.schedule).map_err(|_| Unavailable)?;
            let roster = match self.request.day {
                Some(day) => self.list(day, &proofs)?,
                None => Vec::new(),
            };
            let mut encoded = Vec::new();
            for (key, proof) in self.request.keys.iter().zip(proofs) {
                if proof.state_key != *key {
                    return Err(Unavailable);
                }
                let witness = StateProof {
                    header_version: HEADER_VERSION,
                    header_fields_hash: h.fields_hash(),
                    fields: fields.clone(),
                    proof,
                };
                witness.verify(&info.root).map_err(|_| Unavailable)?;
                encoded.push(witness.encode());
            }
            self.current()?;
            return Ok(Snapshot {
                anchor: self.anchor,
                block: bytes,
                words: fields.words(),
                proofs: encoded,
                roster,
                results,
                history: record.beside.history.encode(),
            });
        }
        Err(Unavailable)
    }
}
