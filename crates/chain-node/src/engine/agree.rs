//! Rule version 5's TDH agreement, as the engine follows it (design 2.3,
//! 2.4; P61 5.3 under rule version 5).
//!
//! Under rule version 5 a TDH day applies by attestation: TDH_DAILY_APPLY
//! is valid in a block once its item's root has passed the bar in the round
//! of the block's day, and that check is chain-exec's, inside execution.
//! So the engine:
//! - **never compares** a block's item with this node's own day (2.8 step
//!   7 runs for rule versions 1 to 4 alone), never holds a block for it and
//!   never marks one invalid for it ([`in_force`]);
//! - keeps a day's lists beside the block that applies it when this node
//!   has lists that give the item's roots (its own day, or lists the store
//!   keeps under the item's key), and otherwise asks peers for them
//!   ([`super::Out::WantLists`]). The apply block reads no list of the day
//!   it applies, so it runs without them: under rule version 5 no
//!   operation that reads the day is open (TXS runs BALANCE_TRANSFER
//!   alone, and the block carries no AUTH item). The rule version that
//!   opens IDENTITY_CREATE, RATING_SET or PROPOSAL_* must add them to the
//!   apply block's ban (design 2.3);
//! - holds a block that can't run because its parent's state reads a day
//!   whose lists this node lacks in the **list wait** ([`super::Wait::Lists`]):
//!   no verdict, no mark, not TDH_WAIT_MAX's eviction and no engine error.
//!   It runs once the lists are fetched and stored ([`super::Engine::tdh_ready`]).
//!   While it waits the ask goes again every [`LISTS_RESEND_MS`], which
//!   takes a fetch sync parked off the shelf;
//! - says while such a block waits on its head ([`ListsWait`]): the node
//!   then neither votes nor proposes, so it feeds no sibling branch and
//!   sends no stale vote. It is behind, and forks from no one;
//! - serves this node's own days' lists from the moment they are derived,
//!   applied or not: they go to the store, which `chain-tdh-lists` serves;
//! - gives the signer this node's own result for a day once it is derived
//!   against the chain's applied day before it ([`OwnResult`]).
//!
//! Nothing here stops block production or finality for a node that holds
//! the lists: a node without them only delays itself.

use std::collections::BTreeSet;
use std::sync::Arc;

use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::DayLists;
use chain_exec::typed::{self, Meta};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use super::daily::{applied_item, lists_key, DayFacts, OwnDay};
use super::import::Pending;
use super::{Engine, EngineError, Out, Wait};
use crate::store::Store;

/// Whether rule version 5's agreement is in force under `rules`
/// (`tdhAgreeMode` 1, from `chain_tx::rules::TDH_AGREE_RULE_VERSION`): a
/// TDH day applies by attestation, and this node's own computation never
/// holds a block nor makes one invalid. `tdhAgreeMode` 0, a later raise's
/// rollback, and every rule version before 5 keep 2.8 step 7's equality.
pub fn in_force(rules: &Rules) -> bool {
    rules.tdh_agree_mode() == 1
}

#[cfg(any(test, feature = "test-chain"))]
thread_local! {
    static TEST_FROM: std::cell::Cell<u64> = const { std::cell::Cell::new(u64::MAX) };
}

/// Rule version 5's agreement in force from `slot` on, on this thread,
/// beside the schedule's: for a test on chain-block's test chain, whose
/// schedule carries rule version 1 alone. `u64::MAX` turns it off.
#[cfg(any(test, feature = "test-chain"))]
pub fn set_test_from(slot: u64) {
    TEST_FROM.with(|c| c.set(slot));
}

fn test_from() -> u64 {
    #[cfg(any(test, feature = "test-chain"))]
    {
        TEST_FROM.with(std::cell::Cell::get)
    }
    #[cfg(not(any(test, feature = "test-chain")))]
    {
        u64::MAX
    }
}

/// How far past the chain's latest applied day this node serves its own
/// days' lists: the pending window, `tdhPendingDays` (7), and one.
pub const SERVE_AHEAD: u32 = 8;

/// At most this many (day, key) the engine asked lists for are kept.
pub const LIVE_WANTED_MAX: usize = 64;

/// How often the lists a block in the list wait waits for are asked for
/// again: 30 s (design 2.4, step 6). Sync's lists fetch parks a fetch no
/// peer served for 10 minutes; an ask takes it off the shelf at once
/// (`sync::lists::ListsFetch::need`).
pub const LISTS_RESEND_MS: u64 = 30_000;

/// A block this node can't execute waits on its head, for want of a TDH
/// day's lists (design 2.4, step 6). While there is one the node neither
/// votes nor proposes; it asks peers for the lists meanwhile, and raises
/// TDH_LISTS_WAIT once `since_ms` is 10 minutes past.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListsWait {
    /// The TDH day whose lists this node lacks.
    pub day: u32,
    /// The item that applied it on the waiting block's chain: the lists'
    /// roots and counts, and their key ([`lists_key`]).
    pub item: TdhDailyApply,
    /// When the first block that waits for them arrived (ms).
    pub since_ms: u64,
    /// How many blocks wait for them.
    pub blocks: usize,
}

/// This node's own result for TDH day `day`, as the signer reads it: the
/// day derived against the chain's applied day before it on the head (the
/// first day needs none), and its four lists in the store, served on
/// `chain-tdh-lists` (design 2.3, "Signing in order").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnResult {
    pub day: u32,
    /// The TDH_DAILY_APPLY item this node computed: its dayRoot is what the
    /// signer signs.
    pub item: TdhDailyApply,
    /// The key the lists are kept and served under ([`lists_key`]).
    pub key: B32,
    /// The key of the applied day before it, whose wallet list the change
    /// list was made on; `None` for the first day.
    pub on: Option<B32>,
    /// What the daily path handed over with the day: the history pair and
    /// the source class the attestation signs. `None` when it gave none
    /// (a day worked out again, or the chain's day).
    pub facts: Option<DayFacts>,
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> Engine<S, P> {
    /// Whether rule version 5's agreement is in force at `slot`.
    pub fn agree_at(&self, slot: u64) -> bool {
        slot >= test_from() || self.sched.rules_at(slot).is_some_and(in_force)
    }

    /// The latest TDH days applied on the chain of block `root`, which the
    /// tree holds or is its base, latest first, at most two: from the held
    /// blocks' items back to the finalized block, then its state's `TdhDay`
    /// records of `tdhCycleCurrent` and the day before.
    pub(crate) fn applied_on(&self, root: &B32) -> Result<Vec<TdhDailyApply>, EngineError> {
        let mut out: Vec<TdhDailyApply> = Vec::new();
        let mut at = *root;
        while let Some(h) = self.tree.get(&at) {
            for item in h.applied.tdh.iter().rev() {
                if out.len() < 2 && out.last().is_none_or(|l| item.cycle_day < l.cycle_day) {
                    out.push(*item);
                }
            }
            if out.len() >= 2 {
                return Ok(out);
            }
            at = h.record.parent;
        }
        let base = &self.tree.base().state;
        let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
        let current = current_day(base)?;
        for day in [current, current.saturating_sub(1)] {
            if day == 0 || out.len() >= 2 || out.last().is_some_and(|l| day >= l.cycle_day) {
                continue;
            }
            if let Some(item) = applied_item(base, day).map_err(halt)? {
                out.push(item);
            }
        }
        Ok(out)
    }

    /// Whether execution holds `item`'s day under its roots and counts.
    pub(crate) fn holds_lists(&self, item: &TdhDailyApply) -> bool {
        self.tdh.roots(item.cycle_day) == Some(DayLists::of(item.cycle_day, &item.record()))
    }

    /// The first of the latest days applied on `parent`'s chain whose lists
    /// execution doesn't hold: what a block on it that couldn't run waits
    /// for. `None` when it holds both.
    pub(crate) fn lists_lacking(&self, parent: &B32) -> Result<Option<TdhDailyApply>, EngineError> {
        Ok(self.applied_on(parent)?.into_iter().find(|i| !self.holds_lists(i)))
    }

    /// Asks peers for `item`'s lists, once a (day, key), unless the store
    /// keeps lists under its key already. `slot` is the applying block's.
    pub(crate) fn want_live(&mut self, item: &TdhDailyApply, slot: u64, out: &mut Vec<Out<P>>) {
        let (day, key) = (item.cycle_day, lists_key(item));
        if self.live_wanted.contains_key(&(day, key)) {
            return;
        }
        self.live_wanted.insert((day, key), *item);
        while self.live_wanted.len() > LIVE_WANTED_MAX {
            self.live_wanted.pop_first();
        }
        if self.store.tdh(day, &key).is_none() {
            out.push(Out::WantLists { day, item: Box::new(*item), slot });
            let now_ms = self.sched.slot_start_ms(self.now_slot).unwrap_or(0);
            self.lists_asked.insert((day, key), (slot, now_ms));
        }
    }

    /// Asks again for the lists each block in the list wait waits for, when
    /// [`LISTS_RESEND_MS`] has passed since the last ask at the slot the
    /// engine is in: a fetch sync parked, every peer having said it holds
    /// none or none having answered, is taken off the shelf. Lists the
    /// store keeps already aren't asked for: the next pass that reads them
    /// runs the blocks.
    pub(crate) fn resend_lists(&mut self, out: &mut Vec<Out<P>>) {
        let Some(now_ms) = self.sched.slot_start_ms(self.now_slot) else { return };
        let waiting: BTreeSet<(u32, B32)> = self.pool.lists_waits().map(|(_, w)| w).collect();
        for (day, key) in waiting {
            let Some(item) = self.live_wanted.get(&(day, key)).copied() else { continue };
            if self.store.tdh(day, &key).is_some() {
                continue;
            }
            let (slot, last) = self.lists_asked.get(&(day, key)).copied().unwrap_or((self.now_slot, 0));
            if now_ms.saturating_sub(last) >= LISTS_RESEND_MS {
                out.push(Out::WantLists { day, item: Box::new(item), slot });
                self.lists_asked.insert((day, key), (slot, now_ms));
            }
        }
    }

    /// Asks peers for the lists of `item` ahead of its apply (design 2.4,
    /// step 6's prefetch): the pool calls it once the item's root has
    /// passed a third of the bar on the head. Nothing when execution or the
    /// store holds them, or they were asked for. `slot` is the head's.
    pub fn want_lists(&mut self, item: &TdhDailyApply, slot: u64) -> Vec<Out<P>> {
        let mut out = Vec::new();
        if self.agree_at(self.now_slot.max(slot)) && !self.holds_lists(item) {
            self.want_live(item, slot, &mut out);
        }
        out
    }

    /// Holds `p`, which can't run until execution holds `item`'s lists,
    /// in the list wait, and asks for them. Its copy check passed when
    /// `checked`: a copy with no verdict that the voter reads, keyed as the
    /// pool keys it. Said once a (day, key).
    pub(super) fn lists_wait_for(
        &mut self,
        p: Pending<P>,
        item: &TdhDailyApply,
        checked: bool,
        block: &str,
        out: &mut Vec<Out<P>>,
    ) {
        let (day, key) = (item.cycle_day, lists_key(item));
        self.want_live(item, p.m.block().header.slot, out);
        if self.lists_said.insert((day, key)) {
            while self.lists_said.len() > LIVE_WANTED_MAX {
                self.lists_said.pop_first();
            }
            tracing::warn!(
                "chain: {block} reads TDH day {day}'s lists, which this node doesn't hold yet; it waits while they \
                 are fetched from peers, not marked invalid, and this node neither votes nor proposes on it meanwhile"
            );
        }
        let pool_key = (p.root(), chain_tx::hash::keccak256(&p.bytes));
        if self.hold(p, Wait::Lists(day, key), out) && checked {
            let pool = &self.pool;
            self.tdh_checked.retain(|k| pool.holds_key(k));
            self.tdh_checked.insert(pool_key);
        }
    }

    /// Takes into execution the lists the store keeps for each day asked
    /// for whose lists execution doesn't hold, once they give the item's
    /// roots (fetched, or this node's own written since). Gives the (day,
    /// key) execution holds now.
    pub(crate) fn adopt_lists(&mut self) -> Result<BTreeSet<(u32, B32)>, EngineError> {
        let mut held = BTreeSet::new();
        let wanted: Vec<((u32, B32), TdhDailyApply)> = self.live_wanted.iter().map(|(k, i)| (*k, *i)).collect();
        for ((day, key), item) in wanted {
            if self.holds_lists(&item) || self.adopt(&item)? {
                held.insert((day, key));
            }
        }
        Ok(held)
    }

    /// Takes into execution the lists of the latest days applied on
    /// `parent`'s chain that execution lacks, where the store keeps lists
    /// that give their items' roots, or this node's own day is the item.
    /// Whether it took any.
    pub(crate) fn adopt_for(&mut self, parent: &B32) -> Result<bool, EngineError> {
        let mut took = false;
        for item in self.applied_on(parent)? {
            if !self.holds_lists(&item) {
                took |= self.adopt(&item)?;
            }
        }
        Ok(took)
    }

    /// `item`'s lists into execution, from the store under its key, or
    /// this node's own day when the item is it (into the store too, then):
    /// whether they were at hand and give the item's roots.
    fn adopt(&mut self, item: &TdhDailyApply) -> Result<bool, EngineError> {
        let (day, key) = (item.cycle_day, lists_key(item));
        let (lists, own) = match self.store.tdh(day, &key) {
            Some(l) => (l.clone(), false),
            None => match self.daily.day(day).filter(|o| o.item == *item) {
                Some(own) => (own.lists.clone(), true),
                None => return Ok(false),
            },
        };
        let want = DayLists::of(day, &item.record());
        let mut trial = chain_exec::tdh::HeldLists::new();
        if trial.insert_lists(day, lists.clone()).ok() != Some(want) {
            return Ok(false);
        }
        if own {
            self.store.put_tdh(day, &key, &lists)?;
        }
        self.tdh
            .insert_lists(day, lists)
            .map_err(|_| EngineError::Invariant("lists that gave their roots don't insert"))?;
        // The day can finalize before its lists arrive. Only an exact,
        // already finalized application can be waiting for this item.
        if let Some(index) = self.daily.profile_history() {
            index.adopted(item, &self.tdh, self.daily.profile_details(item));
        }
        if self.ahead.as_ref().is_some_and(|(a, _, _)| *a == day) {
            self.ahead = None;
        }
        Ok(true)
    }

    /// Puts this node's own days past the head's latest applied one, up to
    /// [`SERVE_AHEAD`], in the store under their items' keys, so
    /// `chain-tdh-lists` serves them from the moment they are derived
    /// (design 2.4, step 1). Rule version 5 only.
    pub(crate) fn serve_own(&mut self) -> Result<(), EngineError> {
        if !self.agree_at(self.now_slot) {
            return Ok(());
        }
        let current = current_day(self.tree.head_state())?;
        if current == 0 {
            return Ok(());
        }
        for day in current.saturating_add(1)..=current.saturating_add(SERVE_AHEAD) {
            self.serve_day(day)?;
        }
        Ok(())
    }

    /// This node's own day `day` in the store, if it holds one: its key.
    fn serve_day(&mut self, day: u32) -> Result<Option<(Arc<OwnDay>, B32)>, EngineError> {
        let Some(own) = self.daily.day(day) else { return Ok(None) };
        let key = lists_key(&own.item);
        if self.store.tdh(day, &key).is_none() {
            self.store.put_tdh(day, &key, &own.lists)?;
        }
        Ok(Some((own, key)))
    }

    /// The list wait on the head (design 2.4, step 6): a block waits for a
    /// day's lists on the head, or on an ancestor of the head from a slot
    /// after the head's. While there is one the node neither votes nor
    /// proposes. Rule version 5 only: no block waits so otherwise.
    pub fn lists_wait(&self) -> Option<ListsWait> {
        let head = self.tree.head();
        let head_slot = self.tree.slot_of(&head).unwrap_or(self.tree.base().slot);
        // The head and its ancestors in the tree, the finalized block's
        // included.
        let mut chain = BTreeSet::from([head]);
        let mut at = head;
        while let Some(h) = self.tree.get(&at) {
            at = h.record.parent;
            chain.insert(at);
        }
        let mut found: Option<ListsWait> = None;
        for (p, wait) in self.pool.lists_waits() {
            let (day, key) = wait;
            let parent = p.m.block().header.parent_root;
            let on = parent == head || (chain.contains(&parent) && p.m.block().header.slot > head_slot);
            if !on {
                continue;
            }
            let Some(item) = self.live_wanted.get(&(day, key)) else { continue };
            match &mut found {
                Some(w) if w.day == day && lists_key(&w.item) == key => {
                    w.blocks += 1;
                    w.since_ms = w.since_ms.min(p.received_ms);
                }
                Some(w) if day >= w.day => {}
                _ => found = Some(ListsWait { day, item: *item, since_ms: p.received_ms, blocks: 1 }),
            }
        }
        found
    }

    /// This node's own result for TDH day `day` ([`OwnResult`]), once it is
    /// derived against the chain's applied day before it on the head, its
    /// lists held here: the first day (no day applied on the head) needs
    /// none. A day made on another day before is made again on the chain's
    /// by the daily path ([`super::daily::Daily::follow_applied`]) first.
    /// The lists go to the store, served. `None` while the day isn't
    /// derived, the head hasn't applied the day before (or has passed it),
    /// or this node doesn't hold that day's lists yet: they are asked for.
    ///
    /// # Errors
    ///
    /// The store, or a state that doesn't read.
    pub fn own_result(&mut self, day: u32) -> Result<(Option<OwnResult>, Vec<Out<P>>), EngineError> {
        self.own_result_on(day, None)
    }

    /// [`Engine::own_result`] against `passing`, the day before as it
    /// passes the bar in this round on the head and hasn't applied yet
    /// (design 2.3, "Signing in order": "applied on its head, or passing
    /// there in this round"), which the signer's pool holds by its root:
    /// the day is derived on its lists, asked for while this node lacks
    /// them. `None` for `passing` reads the head's applied day before.
    ///
    /// # Errors
    ///
    /// The store, or a state that doesn't read.
    pub fn own_result_on(
        &mut self,
        day: u32,
        passing: Option<&TdhDailyApply>,
    ) -> Result<(Option<OwnResult>, Vec<Out<P>>), EngineError> {
        let mut out = Vec::new();
        let head_slot = self.tree.slot_of(&self.tree.head()).unwrap_or(self.tree.base().slot);
        if !self.agree_at(self.now_slot.max(head_slot)) {
            return Ok((None, out));
        }
        let Some((own, key)) = self.serve_day(day)? else { return Ok((None, out)) };
        let halt = |e: chain_exec::ExecError| EngineError::halt(&e);
        let head = self.tree.head_state();
        let current = current_day(head)?;
        let before = match (day.checked_sub(1), passing) {
            (Some(d), Some(p)) if p.cycle_day == d => Some(*p),
            (_, Some(_)) => return Ok((None, out)),
            (Some(d), None) if current != 0 => applied_item(head, d).map_err(halt)?,
            _ => None,
        };
        let Some(before) = before else {
            // The first day, 5.3's genesis day (the day of the schedule's
            // entry 0), with no day applied before it: its change list is
            // empty by rule.
            let first = current == 0 && super::day_of(&self.sched, 0)? == day;
            return Ok((
                first.then_some(OwnResult { day, item: own.item, key, on: None, facts: self.daily.facts(day) }),
                out,
            ));
        };
        let on = lists_key(&before);
        if self.own_checked.get(&day) == Some(&(key, Some(on))) {
            return Ok((Some(OwnResult { day, item: own.item, key, on: Some(on), facts: self.daily.facts(day) }), out));
        }
        let Some(leaves) = self.lists_of(&before) else {
            self.want_live(&before, head_slot, &mut out);
            return Ok((None, out));
        };
        let made_on = |o: &OwnDay| super::daily::derive::with_changes(o, &leaves).is_ok_and(|f| f == *o);
        let own = if made_on(&own) {
            own
        } else {
            // Made on another day before than the chain's: the daily path
            // makes it again on the chain's, then it is read again.
            self.daily.follow_applied(&before, &leaves);
            match self.serve_day(day)? {
                Some((again, _)) if made_on(&again) => again,
                _ => return Ok((None, out)),
            }
        };
        let key = lists_key(&own.item);
        self.own_checked.insert(day, (key, Some(on)));
        while self.own_checked.len() > LIVE_WANTED_MAX {
            self.own_checked.pop_first();
        }
        Ok((Some(OwnResult { day, item: own.item, key, on: Some(on), facts: self.daily.facts(day) }), out))
    }

    /// The wallet list of `item`'s day as this node holds it under the
    /// item's roots: execution's, or the store's under its key.
    fn lists_of(&self, item: &TdhDailyApply) -> Option<Vec<chain_exec::tdh::TdhLeaf>> {
        if self.holds_lists(item) {
            return self.tdh.leaves(item.cycle_day).map(<[_]>::to_vec);
        }
        let lists = self.store.tdh(item.cycle_day, &lists_key(item))?;
        let mut trial = chain_exec::tdh::HeldLists::new();
        (trial.insert_lists(item.cycle_day, lists.clone()).ok() == Some(DayLists::of(item.cycle_day, &item.record())))
            .then(|| lists.leaves.clone())
    }

    /// Lets go of the lists asked for, and the days checked, below the
    /// finalized state's day before its applied one.
    pub(crate) fn retain_live(&mut self, current: u32) {
        let floor = current.saturating_sub(1);
        self.live_wanted.retain(|(d, _), _| *d >= floor);
        self.lists_asked.retain(|(d, _), _| *d >= floor);
        self.own_checked.retain(|d, _| *d >= floor);
        self.lists_said.retain(|(d, _)| *d >= floor);
    }
}

/// `state`'s `Meta.tdhCycleCurrent`.
pub(crate) fn current_day<V: StateView + ?Sized>(state: &V) -> Result<u32, EngineError> {
    typed::get::<Meta, _>(state, &keys::meta()).map(|m| m.tdh_cycle_current).map_err(|e| EngineError::halt(&e))
}
