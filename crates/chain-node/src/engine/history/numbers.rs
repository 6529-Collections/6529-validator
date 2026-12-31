//! One cold numbering proof on the authenticated predecessor, continued by
//! the accepted deltas. Keep only compact results on this tree. An equal
//! height or a matching principal counter does not identify a branch.

use super::{decode, missing, Point, Tree};
use crate::store::Store;
use chain_exec::{fees::TermIndex, ordered::Numbered, ExecError};
use chain_state::state::{Diff, StateView};
use chain_tx::hash::B32;
use std::sync::Arc;

#[derive(Clone, Debug)]
struct Stamp {
    root: B32,
    checked: Numbered,
    // An immutable receipt set belongs to one authenticated block. A new
    // branch never reuses a different root at the same height.
    lists: Option<Arc<super::recover::Checked>>,
}

#[derive(Clone, Debug, Default)]
pub(in crate::engine) struct Cache {
    first: u64,
    rows: Arc<[Stamp]>,
    terms: Option<TermIndex>,
}

impl Cache {
    pub(super) fn terms(&self) -> Result<&TermIndex, ExecError> {
        self.terms.as_ref().ok_or_else(missing)
    }

    pub(super) fn lists(&self, height: u64) -> Option<&super::recover::Checked> {
        self.rows.get(usize::try_from(height.checked_sub(self.first)?).ok()?)?.lists.as_deref()
    }

    pub(super) fn get(&self, height: u64) -> Option<&Numbered> {
        let at = usize::try_from(height.checked_sub(self.first)?).ok()?;
        Some(&self.rows.get(at)?.checked)
    }

    pub(super) fn for_path<S: Store>(
        tree: &Tree,
        store: &S,
        points: &[Point],
        sched: &super::Schedule,
        until: Option<std::time::Instant>,
    ) -> Result<Self, ExecError> {
        let first = points.first().ok_or_else(missing)?.header.height;
        // Move the projection forward in place on the common branch.
        // A concurrent immutable bundle keeps its own snapshot by COW.
        // An error discards this cache and requires authenticated replay.
        // A local preview may run out of time. Leave the driver's
        // accepted cache in place until the complete check succeeds.
        let mut previous = if until.is_some() { tree.numbers.borrow().clone() } else { tree.numbers.take() };
        if previous.first == first
            && previous.rows.len() == points.len()
            && previous.rows.last().map(|r| r.root) == points.last().map(|p| p.header.block_root())
        {
            // The accepted tip commits to the whole checked ancestry.
            *tree.numbers.borrow_mut() = previous.clone();
            return Ok(previous);
        }
        // The projection is valid only through its exact tip. A sibling or
        // a shorter branch reconstructs from the authenticated predecessor.
        let extending = previous.first == first
            && !previous.rows.is_empty()
            && previous.rows.len() <= points.len()
            && previous.rows.last().is_some_and(|tip| tip.root == points[previous.rows.len() - 1].header.block_root());
        let mut terms = if extending {
            previous.terms.take().ok_or_else(missing)?
        } else {
            let base = points.first().ok_or_else(missing)?;
            TermIndex::start(&base.header, &base.fields, &base.state)?
        };
        let mut rows: Vec<Stamp> = Vec::with_capacity(points.len());
        for (i, p) in points.iter().enumerate() {
            super::check_time(until)?;
            let height = p.header.height;
            let root = p.header.block_root();
            let cached = previous.rows.get(i).filter(|s| previous.first == first && s.root == root);
            let checked = if let Some(c) = cached.filter(|_| extending) {
                c.checked
            } else if let Some(last) = rows.last() {
                let before = &points[i - 1].state;
                let after = &p.state;
                let cold;
                let prepared = if let Some(h) = tree.get(&root) {
                    &h.applied.prepared
                } else {
                    // On a cold reopen, recover the exact net writes from
                    // the undo key set. next() prepares them over the real
                    // previous state and compares both resulting roots.
                    let raw = store.history(&root).map_err(|_| missing())?.ok_or_else(missing)?;
                    let (body, prefix) = super::stores::split(&raw, sched, p.header.slot).ok_or_else(missing)?;
                    if prefix != p.store_prefix {
                        return Err(missing());
                    }
                    let (_, undo) = decode(body).ok_or_else(missing)?;
                    let mut writes = Diff::new();
                    for (k, value) in undo {
                        if before.get(&k).map_err(|_| missing())? != value {
                            return Err(missing());
                        }
                        let changed = after.get(&k).map_err(|_| missing())?;
                        if changed != value {
                            writes.insert(k, changed);
                        }
                    }
                    cold = before.prepare(writes).map_err(|_| missing())?;
                    &cold
                };
                let next = last.checked.prepared(before, after, height, prepared)?;
                terms.push(&p.header, &p.fields, before, after, prepared)?;
                next
            } else {
                Numbered::full(&p.state, height)?
            };
            if !checked.matches(&p.state, height) {
                return Err(missing());
            }
            let lists = (!p.lists.is_empty()).then(|| cached.and_then(|s| s.lists.clone()).unwrap_or_default());
            rows.push(Stamp { root, checked, lists });
        }
        let complete = Self { first, rows: rows.into(), terms: Some(terms) };
        *tree.numbers.borrow_mut() = complete.clone();
        Ok(complete)
    }
}
