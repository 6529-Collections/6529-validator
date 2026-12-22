//! The planner duty: each epoch's plan, drawn on the head's chain, for the
//! proposer and the voter ([`Shared::plans`]).
//!
//! - **When.** Each pass it holds the plans of the current epoch and the
//!   next, drawn on the head's state advanced to each epoch's first slot,
//!   so a head however far behind the clock still gives this node its
//!   duties. The key is read again when the head moves. A read that failed,
//!   the key's or the plan's after it, is tried again at each new slot,
//!   since no block may come to move the head; the epoch has no plan
//!   meanwhile. An epoch's plan goes once the epoch is over. What fails a
//!   read today is a list the store dropped at load ([`super::chain::Open`]'s
//!   `refused`): a roster list the plan reads, or a TDH day's lists the
//!   roster fix's cap reads through slot processing until sync fetches
//!   them again. A TDH day no node holds yet fails nothing: no block
//!   applies it, so slot processing reads the last day applied, whose
//!   lists the engine holds.
//! - **What a failing read costs.** Each slot it keeps failing, the key's
//!   slot processing and, when the key reads, the plan's: two runs from
//!   the head's slot to the epoch's first slot, for each of the two
//!   epochs. [`PlannerCounts::failed`] counts the failed reads, so a node
//!   that can't plan shows.
//! - **Again.** A plan is keyed by what it was drawn from: the epoch's
//!   seed and its day's roster on the head's chain ([`Draw::key`]). When
//!   the head moves to a branch where either differs, as a reorg across
//!   the epoch's boundary can, the plan is drawn again; when the new head
//!   gives no key, the plan is let go rather than kept from another
//!   branch. The plans of the current epoch and the next are drawn again
//!   too, in the same pass, when the own keys change while the node runs
//!   (a key made on this computer joins the duties, or one leaves them:
//!   `crate::keyring::Reconcile`), so a new key's seats and turns are in
//!   them; the plans kept of earlier epochs stay as they were. A read made
//!   for that alone that fails keeps the plan held for the keys it has, and
//!   the read stays owed, tried again at each new slot until it works: on
//!   the head the plan held was drawn on, or on a head that moved since and
//!   gives the plan held's key (its seed and roster) all the same.
//! - **How.** [`Draw`] is the engine's side: the committees of each slot
//!   (`committees::of_slot`) and its proposer (`committees::proposer`) on
//!   the head's view, and this node's keys among them.

use chain_tx::hash::B32;

use super::chain::Chain;
use super::draw::Drawn;
use super::duties::{Duty, Plan, Shared};
use super::ports::Cx;
use crate::sm::forkchoice::{Head, SlotClock};

/// What an epoch's plan is drawn from on a head's chain, and the source its
/// votes carry: the seed, the day's roster, and the state's justified
/// checkpoint at its first slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Key {
    pub seed: B32,
    pub roster_root: B32,
    pub source: crate::sm::forkchoice::ChainCheckpoint,
}

impl Key {
    fn of(p: &Plan) -> Key {
        Key { seed: p.seed, roster_root: p.roster_root, source: p.source }
    }
}

/// Epoch draws from the engine's view of a head.
pub trait Draw<C>: Send {
    /// What epoch `epoch`'s duties are drawn from on the chain of `head`
    /// ([`Key`]); `Err` says why that chain's view can't give it.
    fn key(&self, cx: &Cx<'_, C>, head: &B32, epoch: u64) -> Drawn<Key>;

    /// Epoch `epoch`'s plan on the chain of `head`, with the seats and
    /// proposals of the keys `own`; `Err` says why the view can't give it.
    fn plan(&self, cx: &Cx<'_, C>, head: &B32, epoch: u64, own: &[B32]) -> Drawn<Plan>;
}

/// What the planner did, for the tests and the snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlannerCounts {
    pub drawn: u64,
    /// Plans drawn again for a changed seed or roster.
    pub redrawn: u64,
    /// Reads that failed, a key's or a plan's, each tried again at the
    /// next slot. Not in the snapshot yet: the duties sit behind the
    /// frozen `DutyPort`, which has no call for their counts (the voter's
    /// neither). When it gains one, the snapshot's counts carry these, and
    /// a node whose `failed` climbs slot after slot with no plan is one
    /// that can't sign.
    pub failed: u64,
}

/// The planner duty.
pub struct Planner<C> {
    draw: Box<dyn Draw<C>>,
    /// The head each epoch's plan was last read on, and for a read that
    /// failed, the key's or the plan's, the slot it failed in: tried again
    /// at the next slot.
    read_on: std::collections::BTreeMap<u64, (B32, Option<u64>)>,
    /// The own keys the plans held were drawn with; `None` before the
    /// first pass.
    own: Option<Vec<B32>>,
    /// Epochs whose plan held was drawn with other own keys, each with the
    /// head it was drawn on: drawn again at the next read.
    owed: std::collections::BTreeMap<u64, B32>,
    pub counts: PlannerCounts,
}

impl<C> Planner<C> {
    pub fn new(draw: Box<dyn Draw<C>>) -> Planner<C> {
        Planner {
            draw,
            read_on: Default::default(),
            own: None,
            owed: Default::default(),
            counts: PlannerCounts::default(),
        }
    }

    /// An owed read on `head` failed in `slot` (`owed`): the
    /// plan held stays for the keys it has, as `head`'s, and the read is
    /// made again at the next slot.
    fn still_owed(&mut self, epoch: u64, head: B32, slot: u64) {
        self.read_on.insert(epoch, (head, Some(slot)));
        self.owed.insert(epoch, head);
        self.counts.failed += 1;
    }

    /// A read on `head` failed in `slot`: the epoch has no plan, since one
    /// held is another key's, and the read is tried again at the next slot.
    fn failed(&mut self, epoch: u64, head: B32, slot: u64, shared: &mut Shared) {
        self.read_on.insert(epoch, (head, Some(slot)));
        shared.plans.remove(&epoch);
        self.counts.failed += 1;
    }
}

impl<C: Chain> Duty<C> for Planner<C> {
    /// Never due on its own: it runs in each pass's first step, before the
    /// duties that read its plans.
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared) {
        let Head::Block(head) = cx.choice.fc().head() else { return };
        let clock = cx.choice.clock();
        let now = clock.epoch(cx.now.slot);
        // From rule version 4 the plans of the epochs whose votes a block
        // may still include stay, so the voter votes an own seat slot of an
        // earlier one late (P61 8.3): voteInclusionEpochs - 1 before this.
        let keep = match clock.schedule().rules_at(cx.now.slot) {
            Some(r) if clock.backup_rules(cx.now.slot) => u64::from(r.vote_inclusion_epochs).saturating_sub(1),
            _ => 0,
        };
        shared.plans.retain(|e, _| e.saturating_add(keep) >= now);
        self.read_on.retain(|e, _| *e >= now);
        self.owed.retain(|e, _| *e >= now);
        let own: Vec<B32> = shared.signer.key_ids().copied().collect();
        // The own keys changed since the plans held were drawn (a key added
        // or dropped while the node runs, crate::keyring::Reconcile): this
        // epoch's plan and the next's are owed a draw with them, made now,
        // on this head, with their seats and turns. The plans kept of
        // earlier epochs stay, so the keys that had seats there still vote
        // them late.
        if self.own.as_ref().is_some_and(|o| *o != own) {
            for epoch in [now, now.saturating_add(1)] {
                if let (true, Some((h, None))) = (shared.plans.contains_key(&epoch), self.read_on.get(&epoch)) {
                    self.owed.insert(epoch, *h);
                }
            }
        }
        self.own = Some(own.clone());
        for epoch in [now, now.saturating_add(1)] {
            let owed = self.owed.get(&epoch).copied();
            // Read again when the head moved, when a draw with the own keys
            // is owed, and a failed read at each new slot: the lists it
            // waits for can come with no block to move the head.
            match self.read_on.get(&epoch) {
                Some((h, None)) if *h == head && owed.is_none() => continue,
                Some((h, Some(slot))) if *h == head && *slot == cx.now.slot => continue,
                _ => {}
            }
            // A read owed for the own keys alone, on the head the plan held
            // was drawn on: one that fails keeps that plan for the keys it
            // has, rather than leave them none, and stays owed.
            let keep = owed == Some(head);
            let Ok(key) = self.draw.key(cx, &head, epoch) else {
                // No key on this head: a plan from another branch's is not
                // this one's.
                if keep {
                    self.still_owed(epoch, head, cx.now.slot);
                } else {
                    self.owed.remove(&epoch);
                    self.failed(epoch, head, cx.now.slot, shared);
                }
                continue;
            };
            let held = shared.plans.get(&epoch);
            let same = held.is_some_and(|p| Key::of(p) == key);
            if owed.is_none() && same {
                self.read_on.insert(epoch, (head, None));
                continue;
            }
            let again = held.is_some();
            let Ok(mut plan) = self.draw.plan(cx, &head, epoch, &own) else {
                // The key read and the plan didn't: a plan held is another
                // key's, and the read counts as done only once a plan is.
                // An owed draw's plan held whose key this head gives too is
                // this head's plan still, for the keys it has.
                if keep || (owed.is_some() && same) {
                    self.still_owed(epoch, head, cx.now.slot);
                } else {
                    self.owed.remove(&epoch);
                    self.failed(epoch, head, cx.now.slot, shared);
                }
                continue;
            };
            self.owed.remove(&epoch);
            self.read_on.insert(epoch, (head, None));
            plan.epoch = epoch;
            (plan.seed, plan.roster_root, plan.source) = (key.seed, key.roster_root, key.source);
            shared.plans.insert(epoch, plan);
            self.counts.drawn += 1;
            if again {
                self.counts.redrawn += 1;
            }
        }
    }
}
