//! Finalization (ENGINE.md 3): when fork choice moves `finalized`, the
//! newly finalized blocks' diffs go to the store's state in order, the
//! blocks that don't descend from the finalized one leave the tree, from
//! memory only (every body stays on disk), the days no block can come for
//! any more are sealed, and the roster lists no held state reads are
//! dropped.
//!
//! **Roster lists, per fork.** A list is kept under its day and the
//! `rosterRoot` of the Roster record it was made under. Every block the
//! tree holds descends from the finalized one, so the Roster records any
//! of their states holds are the finalized state's or the ones their own
//! fixes made. A list is dropped once neither holds its (day, root): never
//! because one fork's retention dropped the day, which would stop another
//! fork's next block.
//!
//! **TDH lists leave memory once no held state reads them.** A day's lists
//! are read while a state record commits them: its `TdhDay[N]`, a binding
//! pass that still reads them after `TdhDay[N]` goes, and, under the rule
//! versions with proposals ([L]), a live proposal's snapshot
//! (`TdhInputs::leaf_under`): chain-exec's `tdh::days_read` names them for
//! a state. Execution keeps a day's lists while the finalized state's
//! `days_read` names (day, walletRoot), or the day is above its
//! `tdhCycleCurrent`: applied on a branch above it, or not yet applied.
//! Every day's lists stay on disk for as long as its blocks' bodies (5.2),
//! where sync's lists server and a replay read them; the store's own
//! memory copy goes with its retire call, which comes with the disk store.
//! Each day held costs, in memory, its wallet list three times over (the
//! store's copy, execution's copy and its cluster index), each leaf 72
//! bytes (`TdhLeaf`, test `a_tdh_leaf_takes_72_bytes`), plus its change,
//! pair and actor lists: about 216 bytes a wallet, 21.6 MB for 100,000
//! wallets, for each of the two or three days held.
//!
//! **Old days go to the daily path.** A newly finalized block that applied
//! a TDH day as an old day (2.8 step 7, `Engine::old_at`) gives that day,
//! its item and the lists the store keeps under the item's key, to the
//! daily path as the chain's (`Daily::chain_day`), before the finalization
//! commits. A node that never computed the day then has day N for day
//! N + 1's change list. Only a finalized block's day goes, finality being
//! the anchor: a block at or below the trusted slot on another fork can be
//! kept for a while, and leaves the tree when finality passes it. And only
//! the finalized state's applied day: the next day's change list reads it,
//! and none reads a day below. Until the daily path holds that day as the
//! chain's, it goes again at each finalization (from the `TdhDay` record)
//! while finality is on old days or the day is at or below the release
//! checkpoint's, so a hand-off a crash or a disk error lost comes again,
//! after a restart too. The daily path writes these days on the engine's
//! thread, around the release's checkpoint alone: a day's file and the next
//! day's made again, each a few MB.

use std::collections::BTreeSet;

use chain_block::finalized;
use chain_block::frame::{slot_step, Inputs};
use chain_exec::consensus::points;
use chain_exec::typed::{self, Roster};
use chain_state::{keys, records, State};
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::schedule::Schedule;
use chain_tx::sig::Native;

use super::lists::Rosters;
use super::{day_of, Engine, EngineError};
use crate::sm::forkchoice;
use crate::store::{Store, StoreError};

/// What a finalization did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Finalization {
    /// The blocks finalized, in order: their diffs are the store's state.
    pub finalized: Vec<B32>,
    /// The blocks that left the tree for not descending from the
    /// finalized one.
    pub pruned: Vec<B32>,
    /// The UTC days sealed.
    pub sealed: Vec<u32>,
    /// The roster lists dropped, by (day, rosterRoot).
    pub dropped: Vec<(u32, B32)>,
    /// The copies and blocks let go for being left behind: in the pool at
    /// or below the finalized slot or on a parent that left the tree, and
    /// waiting for their TDH day or to be kept on such a parent.
    pub let_go: Vec<B32>,
    /// The kept points' sync, when the head moved to the finalized block
    /// for not descending from it.
    pub synced: Option<points::Synced>,
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> Engine<S, P> {
    /// Read the durable checkpoint on demand. The local head must have
    /// processed the epoch that finalized it. Fork choice can get there
    /// first at a slot tick, so wait for a later head in that case.
    /// The anchor and a missing block also give no record. A store read
    /// error propagates to the caller without changing the engine.
    pub fn finalized_record(&self) -> Result<Option<finalized::Record>, StoreError> {
        self.read_finalized_record(None)
    }

    pub(crate) fn read_finalized_record(&self, budget: Option<usize>) -> Result<Option<finalized::Record>, StoreError> {
        let base = self.tree.base();
        let Some(at) = self.store.finalized() else { return Ok(None) };
        if at.height == 0 || (at.height, at.root) != (base.height, base.root) {
            return Ok(None);
        }
        let bytes = match budget {
            Some(max) => self.store.bounded_block(&at.root, max)?,
            None => self.store.block_bytes(&at.root)?,
        };
        let Some(bytes) = bytes else { return Ok(None) };
        let Ok(block) = chain_block::codec::Block::decode(&bytes) else { return Ok(None) };
        let state = self.store.finalized_state();
        if (block.header.slot, block.header.height) != (base.slot, base.height) || state.roots() != base.state.roots() {
            return Ok(None);
        }
        let Ok(fields) = base.beside.finalized_commitment(state, &self.sched, base.slot, base.height) else {
            return Ok(None);
        };
        Ok(finalized::record(self.tree.head_state(), &self.sched, &block.header, &fields))
    }

    /// Fork choice moved `finalized` to block `root`, which the tree holds:
    /// the store commits each newly finalized block's diff in order, the
    /// tree takes `root` as its base and lets go of every block that
    /// doesn't descend from it, each day whose last slot is at or below
    /// `root`'s is sealed, and the roster lists no held state reads are
    /// dropped. The same root again changes nothing.
    pub fn finalize(&mut self, root: &B32) -> Result<Finalization, EngineError> {
        let path = self.tree.branch(root)?;
        if path.is_empty() {
            return Ok(Finalization::default());
        }
        let (old_slot, old_head) = (self.tree.base().slot, self.tree.head());
        self.give_old_days(&path)?;
        let mut parent_slot = old_slot;
        for r in &path {
            let h = self.tree.get(r).ok_or(EngineError::Invariant("a finalized block the tree lost"))?;
            let mut boundary = None;
            // A day's first block: the day's membership at its parent, from
            // the state it runs on, before its own diff goes in. Never stops
            // the finalization; a day not kept waits on the daily side.
            if let Some(k) = &self.membership {
                let state = self.store.finalized_state();
                let diff = h.applied.prepared.diff();
                match k.before_commit(&self.sched, state, parent_slot, h.record.slot, h.record.height, diff) {
                    Ok(days) => {
                        for day in &days {
                            tracing::info!(
                                cycle = day,
                                height = h.record.height,
                                "chain: the day's membership is kept for its TDH"
                            );
                        }
                        boundary =
                            crate::grant_views::GrantViews::boundary(days, state, self.sched.rules_at(parent_slot));
                        if let Some(b) = &boundary {
                            k.keep_grants(state, b, &h.record.parent);
                        }
                    }
                    Err(why) => tracing::warn!(
                        height = h.record.height,
                        "chain: the day's membership was not kept, so its TDH waits here: {why}"
                    ),
                }
            }
            super::history::remember(&mut self.store, h, &self.sched)?;
            self.store.commit_finalized(r, h.record.height, h.applied.prepared.diff())?;
            // Finalization may cover several blocks. Only this exact
            // post-state has the bindings at application of this day.
            if let ([day], Some(index)) = (h.applied.tdh.as_slice(), self.daily.profile_history()) {
                index.applied(h, self.store.finalized_state(), &self.tdh, self.daily.profile_details(day));
            }
            if let (Some(k), Some(day), Some(height)) = (&self.membership, boundary, h.record.height.checked_sub(1)) {
                k.grants.publish(day, self.store.finalized_state(), height);
            }
            if let Some(k) = &self.membership {
                k.grants.remember(&h.header, &h.applied.commitment);
            }
            parent_slot = h.record.slot;
        }
        // The identity switch as the finalized state holds it (P61 1.14's
        // IdentitySwitch), for the daily TDH: one read a finalization.
        if let Some(k) = &self.membership {
            k.grants.finalized(self.store.finalized_state(), self.sched.rules_at(parent_slot));
            if let Err(why) = k.after_commit(self.store.finalized_state()) {
                tracing::warn!("chain: the identity switch in the finalized state can't be read: {why}");
            }
        }
        let (finalized, pruned) = self.tree.finalize(root)?;
        let synced = if self.tree.head() != old_head { Some(self.sync_points()?) } else { None };
        let tree = &self.tree;
        self.steps.retain(|p| tree.holds(p));
        let fin_slot = tree.base().slot;
        self.proposals.retain(|(slot, _), _| *slot > fin_slot);
        let let_go = self.let_go_finalized();
        let sealed = self.seal(old_slot)?;
        let dropped = self.drop_rosters()?;
        self.retain_tdh()?;
        Ok(Finalization { finalized, pruned, sealed, dropped, let_go, synced })
    }

    /// Day `day`'s wallet list as the chain applied it, for a day's change
    /// list this node can't make from its own day before: the lists the
    /// store keeps under the item that applied the day on the finalized
    /// chain, else on the head's chain (each state's `TdhDay` record names
    /// it), and nothing else while either names it, so another fork's lists
    /// of the day are never taken; with no record of the day, the lists
    /// execution holds for it, then any the store keeps for it. Under rule
    /// version 5 at the head, a day no record names has none: the store
    /// keeps this node's own days and lists fetched ahead of an apply.
    pub fn applied_wallet_list(&self, day: u32) -> Option<Vec<chain_exec::tdh::TdhLeaf>> {
        // The store's lists under a key, in memory or read back once retired.
        let leaves = |key: &B32| match self.store.tdh(day, key) {
            Some(l) => Some(l.leaves.clone()),
            None => self.store.tdh_read(day, key).ok().flatten().map(|l| l.leaves),
        };
        // A chain whose state names the day names its lists: those alone,
        // never another fork's when they aren't at hand.
        let named = |state: &State| super::daily::applied_item(state, day).ok().flatten();
        if let Some(item) = named(&self.tree.base().state).or_else(|| named(self.tree.head_state())) {
            return leaves(&super::daily::lists_key(&item));
        }
        // Rule version 5: a day no chain here has applied has no applied
        // list. The store keeps this node's own days and lists fetched ahead
        // of an apply, neither of them the chain's.
        let head_slot = self.tree.slot_of(&self.tree.head()).unwrap_or(self.tree.base().slot);
        if self.agree_at(head_slot) {
            return None;
        }
        self.tdh.leaves(day).map(<[_]>::to_vec).or_else(|| {
            let (_, key) = self.store.tdh_days().into_iter().find(|(d, _)| *d == day)?;
            leaves(&key)
        })
    }

    /// Gives the daily path the old days the finalization of `path` makes
    /// final (`Daily::chain_day`), before anything of it is committed: a
    /// crash or a failed commit between the two leaves each day given and
    /// the store's finalized block where it was, and a later finalization
    /// takes the blocks again. Each is the item of a block on
    /// `path` that applied a day as an old day (2.8 step 7), never at keep,
    /// where a block of another fork at or below the trusted slot can be
    /// held for a while; with the lists the store keeps under its key.
    ///
    /// Only the finalized state's applied day goes: the next day's change
    /// list reads it, and none reads a day below. When no block on `path`
    /// applies a day, and the daily path doesn't hold that day as the
    /// chain's yet, it goes again from the `TdhDay` record of the finalized
    /// block before this finalization, which applied it at or below that
    /// block: while that block is an old day (on the walked release chain),
    /// or while the day is at or below the release checkpoint's
    /// (`Daily::old_through`), and not below the day before that one, which
    /// the daily path would pass over. So a hand-off a crash or a disk error
    /// lost comes again, after a restart or once finality is past the old
    /// blocks too.
    fn give_old_days(&mut self, path: &[B32]) -> Result<(), EngineError> {
        let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
        let base = self.tree.base();
        let meta = typed::get::<chain_exec::typed::Meta, _>(&base.state, &keys::meta()).map_err(halt)?;
        let mut current = meta.tdh_cycle_current;
        let mut items = Vec::new();
        let mut applies = false;
        for r in path {
            let h = self.tree.get(r).ok_or(EngineError::Invariant("a finalized block the tree lost"))?;
            let old = self.old_at(r, h.record.slot);
            for item in &h.applied.tdh {
                applies = true;
                current = current.max(item.cycle_day);
                if old {
                    items.push(*item);
                }
            }
        }
        // The finalized state's applied day again, applied at or below the
        // finalized block before this finalization, while the daily path
        // doesn't hold it as the chain's: while that block is an old day, or
        // while the day is at or below the release checkpoint's (a restart,
        // or finality past the old blocks in one step, after a lost
        // hand-off). Best effort: a record that doesn't read gives nothing.
        // Not a day below the one before the checkpoint's, which the daily
        // path would pass over anyway.
        let through = self.daily.old_through();
        let old_day = through.is_some_and(|t| current <= t);
        let needed = through.is_none_or(|t| current.saturating_add(1) >= t);
        if !applies
            && current != 0
            && needed
            && !self.daily.holds_chain_day(current)
            && (old_day || self.old_at(&base.root, base.slot))
        {
            items.extend(super::daily::applied_item(&base.state, current).ok().flatten());
        }
        // The finalized state's applied day alone: the next day's change list
        // reads it, and none reads a day below, the applied one being final.
        items.retain(|i| i.cycle_day >= current);
        self.lists_missing_said.retain(|(d, _)| *d >= current);
        for item in &items {
            // In memory, or read back once retired.
            let (day, key) = (item.cycle_day, super::daily::lists_key(item));
            match self.store.tdh(day, &key) {
                Some(lists) => self.daily.chain_day(item, lists),
                None => match self.store.tdh_read(day, &key) {
                    Ok(Some(lists)) => self.daily.chain_day(item, &lists),
                    // Said once a day and key: the hand-off is tried again
                    // at each finalization, and a stuck node's log says
                    // why the chain's day doesn't come.
                    missing => {
                        if self.lists_missing_said.insert((day, key)) {
                            let why = match missing {
                                Err(e) => format!("they don't read: {e}"),
                                _ => "none kept".to_string(),
                            };
                            tracing::warn!(
                                "chain: TDH day {day}'s lists aren't in the chain's store ({why}), so this validator \
                                 can't take the chain's day yet"
                            );
                        }
                    }
                },
            }
        }
        Ok(())
    }

    /// Seals each UTC day from the old finalized block's on whose last slot
    /// is at or below the finalized block's: no block can come for it.
    fn seal(&mut self, old_slot: u64) -> Result<Vec<u32>, EngineError> {
        let from = day_of(&self.sched, old_slot)?;
        // The first day a block can still come for: the next slot's.
        let open = match self.sched.slot_start_ms(self.tree.base().slot + 1) {
            Some(_) => day_of(&self.sched, self.tree.base().slot + 1)?,
            None => return Ok(Vec::new()),
        };
        let mut sealed = Vec::new();
        for day in from..open {
            if !self.store.is_sealed(day) {
                self.store.seal(day)?;
                sealed.push(day);
            }
        }
        Ok(sealed)
    }

    /// The roster fork choice weighs votes with (8.8) for checkpoint `cp`:
    /// the roster of `cp.epoch`'s day in `cp`'s checkpoint state, `cp.root`'s
    /// post-state advanced through slot processing to the epoch's first
    /// slot, with `slotsPerEpoch` in force there. Each key's slice is its
    /// list entry's weight, and `W` the record's, first-day and dormant
    /// keys included: the active bit is FFG's alone. A root of zero is the
    /// anchor's. `None` when the tree doesn't hold `cp.root`. The advance's
    /// slot step is kept with the import's, by (root, slot).
    pub fn weights(&mut self, cp: &ChainCheckpoint) -> Result<Option<forkchoice::Roster>, EngineError> {
        let root = match cp.root {
            ZERO32 => self.store.anchor().ok_or(EngineError::Invariant("a store with no anchor"))?.root,
            r => r,
        };
        if !self.tree.holds(&root) {
            return Ok(None);
        }
        let first = epoch_start(&self.sched, cp.epoch)?;
        let day = day_of(&self.sched, first)?;
        let gap = EngineError::Invariant("a slot past the rule schedule");
        let spe = self.sched.rules_at(first).ok_or(gap)?.slots_per_epoch;
        let state = self.tree.state_of(&root)?;
        let parent = self.tree.parent(&root, &state).ok_or(EngineError::Invariant("a held root the tree lost"))?;
        let mut fixed = None;
        if first > parent.slot {
            let step = match self.steps.get(&root, first) {
                Some(s) => s.clone(),
                None => {
                    let rosters = Rosters(&self.store);
                    let inp = Inputs {
                        sched: &self.sched,
                        tdh: &self.tdh,
                        rosters: &rosters,
                        bls: &*self.bls,
                        secp: &Native,
                        start: &self.start,
                    };
                    let s = match slot_step(&parent, first, &inp) {
                        Ok(s) => s,
                        // Rule version 5: a state that reads a day whose
                        // lists this node lacks (its list wait) gives no
                        // roster yet; fork choice asks again at its next
                        // pass, once the lists are fetched.
                        Err(chain_exec::ExecError::Input(why)) if self.agree_at(first) => {
                            tracing::warn!(
                                "chain: the roster of checkpoint epoch {} can't be read until this node holds a TDH                                  day's lists ({why}); fork choice asks again",
                                cp.epoch
                            );
                            return Ok(None);
                        }
                        Err(e) => return Err(EngineError::halt(&e)),
                    };
                    self.steps.put(root, s.clone());
                    s
                }
            };
            fixed = step.ran().fixes.iter().find(|f| f.day == day).map(|f| (f.record.w, f.entries.clone()));
        }
        let (w, entries) = match fixed {
            Some(x) => x,
            None => {
                let none = EngineError::Invariant("no Roster record of the checkpoint's day");
                let record = roster_of(&state, day)?.ok_or(none)?;
                let none = EngineError::Invariant("no roster list under the checkpoint's Roster record");
                (record.w, self.store.roster(day, &record.roster_root).ok_or(none)?.to_vec())
            }
        };
        let slices = entries.iter().map(|e| (e.key_id, e.weight)).collect();
        Ok(Some(forkchoice::Roster { w, slots_per_epoch: u64::from(spe), slices }))
    }

    /// Keeps, for execution, the TDH days the finalized state reads
    /// (`tdh::days_read`) and every day above its `tdhCycleCurrent`; the
    /// rest leave memory.
    fn retain_tdh(&mut self) -> Result<(), EngineError> {
        let base = &self.tree.base().state;
        let read = chain_exec::tdh::days_read(base).map_err(|e| EngineError::halt(&e))?;
        let meta = typed::get::<chain_exec::typed::Meta, _>(base, &keys::meta()).map_err(|e| EngineError::halt(&e))?;
        let current = meta.tdh_cycle_current;
        self.tdh.retain(|day, root| day > current || read.contains(&(day, *root)));
        self.retain_live(current);
        Ok(())
    }

    /// Drops each roster list whose (day, rosterRoot) neither the finalized
    /// state's Roster record of the day nor any held block's fix names, nor
    /// a NETWORK proposal of the finalized state by its day and top
    /// (`unnamed_rosters`).
    fn drop_rosters(&mut self) -> Result<Vec<(u32, B32)>, EngineError> {
        let fixed: BTreeSet<(u32, B32)> =
            self.tree.blocks().flat_map(|h| h.applied.fixes.iter().map(|f| (f.day, f.record.roster_root))).collect();
        let gone = unnamed_rosters(&self.store, &self.tree.base().state, &fixed)?;
        for (day, root) in &gone {
            self.store.drop_roster(*day, root)?;
        }
        Ok(gone)
    }
}

/// Each roster list `store` holds whose (day, rosterRoot) none of these
/// names: `base`'s Roster record of the day; `fixed`, the held blocks'
/// fixes; a NETWORK proposal of `base`, by its day and top (rule version
/// 19, 8.1), which keeps its list past the record to its PROPOSAL_END.
pub(super) fn unnamed_rosters<S: Store + ?Sized>(
    store: &S,
    base: &State,
    fixed: &BTreeSet<(u32, B32)>,
) -> Result<Vec<(u32, B32)>, EngineError> {
    let mut named = BTreeSet::new();
    for s in chain_exec::handlers::network::lists_named(base).map_err(|e| EngineError::halt(&e))? {
        if let Some(root) = store.roster_at(s.day, &s.top) {
            named.insert((s.day, root));
        }
    }
    let mut gone = Vec::new();
    for (day, root) in store.rosters() {
        let held = roster_of(base, day)?.is_some_and(|r| r.roster_root == root);
        if !held && !fixed.contains(&(day, root)) && !named.contains(&(day, root)) {
            gone.push((day, root));
        }
    }
    Ok(gone)
}

/// Day `day`'s Roster record in `state`, if it holds one.
pub(super) fn roster_of(state: &State, day: u32) -> Result<Option<Roster>, EngineError> {
    let k = keys::roster(day);
    let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
    if !records::exists(state, &k).map_err(|e| halt(e.into()))? {
        return Ok(None);
    }
    typed::get::<Roster, _>(state, &k).map(Some).map_err(halt)
}

/// The first slot of `epoch`: epochs never fall as slots rise.
pub(super) fn epoch_start(sched: &Schedule, epoch: u64) -> Result<u64, EngineError> {
    let past = || EngineError::Invariant("an epoch past the rule schedule");
    let below = |s: u64| sched.epoch(s).is_some_and(|e| e < epoch);
    let mut hi = 1u64;
    while below(hi) {
        hi = hi.checked_mul(2).ok_or_else(past)?;
    }
    let mut lo = 0u64;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if below(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    match sched.epoch(lo) {
        Some(e) if e == epoch => Ok(lo),
        _ => Err(past()),
    }
}
