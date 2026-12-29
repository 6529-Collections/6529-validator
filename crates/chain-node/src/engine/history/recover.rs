//! Recover the off-state disposition of each 1136/v1. A success in the
//! chain's results only means that the relay passed handler checks. Neither
//! that code, a peer flag, nor a local journal bit proves a deciding list.
use super::{keys, missing, typed, Archive, Bundle, ExecError, Finality, Point, Rosters, Store};
use chain_exec::{
    consensus::Bls,
    fees::{ListDisposition, Timeline},
};
use chain_tx::envelope::admit;
use std::sync::OnceLock;

#[derive(Default)]
pub(super) struct Checked(OnceLock<Vec<(u16, ListDisposition)>>);

impl std::fmt::Debug for Checked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checked").field("rows", &self.0.get().map(Vec::len)).finish()
    }
}
impl Checked {
    pub(super) fn row(&self, i: usize) -> Option<&ListDisposition> {
        let entries = self.0.get()?;
        let at = entries.binary_search_by_key(&u16::try_from(i).ok()?, |(n, _)| *n).ok()?;
        Some(&entries[at].1)
    }
}

impl Bundle<'_> {
    fn final_index(&self, parent: &Point, bound: usize) -> Result<usize, ExecError> {
        let f = typed::get::<Finality, _>(&parent.state, &keys::finality())?.finalized;
        let slot = self.schedule.epoch_first_slot(f.epoch).ok_or_else(missing)?;
        let through = self.points[..bound].partition_point(|p| p.header.slot <= slot).saturating_sub(1);
        if through >= bound
            || through > self.through
            || (slot >= self.first && self.points[through].header.block_root() != f.root)
        {
            return Err(missing());
        }
        Ok(through)
    }

    /// Called before opening the candidate timeline. Work oldest first.
    /// Never make an unfinalized earlier list into a deciding one on
    /// account of a later frame's finality.
    pub fn recover_lists<S: Store>(&self, store: &S, bls: &dyn Bls) -> Result<(), ExecError> {
        self.recover_lists_before(store, bls, None)
    }

    /// Only the local operator's preview has a wall-clock budget.
    pub(in crate::engine) fn recover_lists_before<S: Store>(
        &self,
        store: &S,
        bls: &dyn Bls,
        until: Option<std::time::Instant>,
    ) -> Result<(), ExecError> {
        super::check_time(until)?;
        self.recover_store(store, bls, until)?;
        let mut prefix = None;
        let mut appended = 0;
        for i in 1..=self.through {
            super::check_time(until)?;
            let p = &self.points[i];
            if p.lists.is_empty() {
                continue;
            }
            let cache = self.numbers.lists(p.header.height).ok_or_else(missing)?;
            if cache.0.get().is_some() {
                continue;
            }
            if prefix.is_none() {
                prefix = Some(Archive::new(self.schedule).map_err(|_| missing())?);
            }
            let archive = prefix.as_mut().ok_or_else(missing)?;
            let mut tip = None;
            for row in &self.points[appended..i] {
                super::check_time(until)?;
                tip = Some(archive.append(&row.header, &row.fields).map_err(|_| missing())?);
            }
            appended = i;
            let tip = tip.ok_or_else(missing)?;
            if tip.root != p.header.parent_root {
                return Err(missing());
            }
            let parent = &self.points[i - 1];
            let through = self.final_index(parent, i)?;
            let items = self.items_before(through);
            let frames = self.frames_before(&items, through)?;
            let view = archive.view(tip).map_err(|_| missing())?.with_proofs(self);
            let t = Timeline::open(&view, tip, &parent.state, p.fields.native_time, self.first, &frames)
                .ok_or_else(missing)?;
            let rules = self.schedule.rules_at(p.header.slot).ok_or_else(missing)?;
            let rosters = Rosters::prefix(store, &self.points[..i]);
            let mut receipts = Vec::with_capacity(p.lists.len());
            for &index in &p.lists {
                super::check_time(until)?;
                let at = usize::from(index);
                let tx = admit(p.txs.get(at).ok_or_else(missing)?, rules).map_err(|_| missing())?;
                let result = p.results.get(at).ok_or_else(missing)?;
                if tx.tx_id != result.tx_id {
                    return Err(missing());
                }
                let proof = t.replay_list(&rosters, &p.header, index, &tx, result.code, bls)?;
                receipts.push((index, proof));
            }
            if view.proof_failure() || cache.0.set(receipts).is_err() {
                return Err(missing());
            }
        }
        Ok(())
    }
}
