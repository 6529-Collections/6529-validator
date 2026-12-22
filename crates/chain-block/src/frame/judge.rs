//! Judging at the next slot, for the mempool's shell (CHAIN-SPEC 6.5,
//! 8.1, 8.5): what a transaction, an AUTH item or a FAULTS item would meet
//! in a block at a slot on a parent, before the block exists.
//!
//! [`NextSlot::new`] runs a block's prefix once, on the slot step the
//! proposer computes ahead (`slot_step`): the step's writes, then system
//! work, through the private `system_steps` that `run` and
//! `with_votes_view` share, with no SYSTEM item. It keeps the writes as
//! one diff, and the base fees as `run` reads them, after the step and
//! before system work. Each check then runs on an overlay its caller
//! stacks over [`NextSlot::state`], with the context `run` gives the
//! block's sections, so an item meets the state a block's sections see:
//! - [`NextSlot::auth`]: 8.1's checks and writes for one AUTH item of any
//!   kind, as `auth::apply_items` runs it, and for kind 1 a pool's first
//!   looks, cheapest first:
//!   [`NextSlot::auth_account`] (check 1, check 2's count, checks 6 to 10)
//!   and [`NextSlot::auth_signatures`] (checks 1 to 5 through a memo);
//! - [`NextSlot::fault`]: one FAULTS item at the block's next place,
//!   `faults::try_item`;
//! - [`NextSlot::tx`]: one transaction at the block's next place, 1.5's
//!   steps 1 to 8 (`tx::admit_signed_at`), then step 9, the reservation,
//!   the handler and the charge (`tx::execute_charged_in`), with the
//!   block's fees so far and its roster lists. With `nonce_free` its
//!   namespace's next is set to its nonce first, so the nonce is left out
//!   (6.5's entry).
//!
//! Each check keeps its writes in the state it runs on only when it
//! passes, so a caller judging a block's items in order passes the same
//! state from one to the next, and one judging items alone gives each its
//! own overlay. The block's VOTES are not run: a node's mempool judges its
//! items without the votes its block will carry, which an AUTH or FAULTS
//! item or a transaction does not read.

use std::slice;

use chain_exec::consensus::auth;
use chain_exec::consensus::faults::{self, FaultsBlock};
use chain_exec::consensus::lapse::Renewals;
use chain_exec::consensus::naming::Named;
use chain_exec::consensus::roster::Fixed;
use chain_exec::consensus::slot::{Committed, WithFixed};
use chain_exec::fees::{self, BlockFees, FeeStep};
use chain_exec::settle::Names;
use chain_exec::{nonce, tx, Env, EpochClock, ExecError, Fail, Params, TxOutcome};
use chain_state::state::{Diff, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::codes::{Reject, OVERSIZE};
use chain_tx::consensus::{AuthItem, Authorization, Evidence};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::private_groups::RefSlots;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::sig::Verifier;

use super::{fee_rules_of, gap, system_steps, At, BlockView, Inputs, Invalid, Parent, StepAhead};
mod member;
mod ordered;

/// The prefix of a block at a slot on a parent, run once: what each check
/// stacks on.
#[derive(Clone, Debug)]
pub struct NextSlot {
    parent_root: B32,
    parent_slot: u64,
    slot: u64,
    time_ms: u64,
    day: u32,
    height: u64,
    params: Params,
    /// The slot step's writes, then system work's, over the parent's
    /// state.
    diff: Diff,
    ordered: Option<Box<ordered::Prefix>>,
    /// The rosters the step fixed, which the block's sections read beside
    /// the parent's.
    fixes: Vec<Fixed>,
    /// The slot's proposer, whose key takes the transactions' tips.
    proposer: B32,
    /// The base fees the block's transactions pay, read after the step
    /// and before system work, as `run` reads them.
    base: Vec<(u8, u128)>,
}

impl NextSlot {
    /// The prefix of a block at `step`'s slot on `parent`: the step, then
    /// system work with no SYSTEM item. System work the block would refuse
    /// is that refusal; a step of another parent stops.
    pub fn new<V: Verifier>(
        parent: &Parent<'_>,
        step: &StepAhead,
        inp: &Inputs<'_, V>,
    ) -> Result<Result<NextSlot, Invalid>, ExecError> {
        let s = &step.0;
        if (s.parent_root, s.parent_slot) != (parent.root, parent.slot) {
            return Err(ExecError::Invariant("a slot step of another parent"));
        }
        let (sched, slot) = (inp.sched, s.slot);
        let rules = sched.rules_at(slot).ok_or_else(gap)?;
        let time_ms = sched.slot_start_ms(slot).ok_or_else(gap)?;
        let day = u32::try_from(sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
        let activation = sched.entries().first().ok_or_else(gap)?.activation_time_ms;
        let activation_day = u32::try_from(activation / DAY_MS).map_err(|_| gap())?;
        let params = Params { rules: rules.clone(), activation_day, epochs: EpochClock::of(sched).ok_or_else(gap)? };
        let height = parent.height.checked_add(1).ok_or(ExecError::Invariant("a height past 2^64"))?;
        let env = Env {
            block: chain_exec::Block { height, time_ms },
            params: &params,
            tdh: inp.tdh,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let committed = Committed::new(parent.reads(), inp.rosters);
        let rosters = WithFixed::new(&committed, &s.ran.fixes);
        let at =
            At { slot, parent_slot: parent.slot, parent_root: parent.root, sched, bls: inp.bls, rosters: &rosters };
        let mut o: BlockView<'_> = Overlay::new(parent.reads());
        o.absorb(s.diff.clone());
        let base = fees::base_fees_of(&o, &fee_rules_of(rules)?)?;
        let ran = match system_steps(parent, &mut o, &env, &at, day, (&[], &[], None, &[]), &[], &inp.start.imports)? {
            Ok(ran) => ran,
            Err(why) => return Ok(Err(why)),
        };
        let ordered = rules.joint_19().then(|| {
            Box::new(ordered::Prefix {
                parent_roots: parent.state.roots(),
                schedule: chain_tx::schedule::schedule_root(sched.activated(slot)),
                slots: s.diff.clone(),
                system: ran.system,
                work: ran.items_work,
                ordinal: env.entry_ordinal.mark(),
            })
        });
        let diff = o.into_diff();
        let (parent_root, parent_slot, fixes, proposer) =
            (parent.root, parent.slot, s.ran.fixes.clone(), s.proposer.key_id);
        Ok(Ok(NextSlot {
            parent_root,
            parent_slot,
            slot,
            time_ms,
            day,
            height,
            params,
            diff,
            fixes,
            proposer,
            base,
            ordered,
        }))
    }

    /// The slot.
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// The slot's start time.
    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The rule set in force at the slot.
    pub fn rules(&self) -> &Rules {
        &self.params.rules
    }

    /// The base fees a transaction pays there, by fee resource.
    pub fn base_fees(&self) -> &[(u8, u128)] {
        &self.base
    }

    /// The slot's proposer.
    pub fn proposer(&self) -> &B32 {
        &self.proposer
    }

    /// The state the block's sections start from: `parent`'s post-state
    /// with the step's and system work's writes. Stack each check's
    /// overlay on it.
    pub fn state<'p>(&self, parent: &Parent<'p>) -> Result<Overlay<'p, State>, ExecError> {
        self.same(parent)?;
        let mut o = Overlay::new(parent.state);
        o.absorb(self.diff.clone());
        Ok(o)
    }

    fn same(&self, parent: &Parent<'_>) -> Result<(), ExecError> {
        if (parent.root, parent.slot) != (self.parent_root, self.parent_slot) {
            return Err(ExecError::Invariant("a next slot's check on another parent"));
        }
        Ok(())
    }

    /// `f` with the context and environment `run` gives the block's
    /// sections.
    fn with<V: Verifier, R>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        f: impl FnOnce(&chain_exec::consensus::Cx8<'_>, &Env<'_>, &dyn chain_exec::consensus::RosterLists) -> R,
    ) -> Result<R, ExecError> {
        self.same(parent)?;
        let env = Env {
            block: chain_exec::Block { height: self.height, time_ms: self.time_ms },
            params: &self.params,
            tdh: inp.tdh,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let committed = Committed::new(parent.state, inp.rosters);
        let rosters = WithFixed::new(&committed, &self.fixes);
        let at = At {
            slot: self.slot,
            parent_slot: parent.slot,
            parent_root: parent.root,
            sched: inp.sched,
            bls: inp.bls,
            rosters: &rosters,
        };
        Ok(f(&at.unnamed(), &env, &rosters))
    }

    /// A block's renewal meter at this slot (8.1's renewal rule): one for
    /// the AUTH items of one block, judged in order with
    /// [`NextSlot::auth`], or a fresh one for an item judged alone.
    pub fn renewals(&self) -> Renewals {
        Renewals::for_block(&self.params.rules)
    }

    /// One AUTH item's checks and writes (8.1) on `s`, the state the
    /// block's items before it left, as `auth::apply_items` runs it, under
    /// the start check's registry domain (`Inputs::start`): kind 1 under
    /// every rule version, kinds 2 and 3 while the join rules run, else
    /// 0x2C10 AUTH_KIND. Its renewal reads go on `renewals`, the meter the
    /// block's items before it left. Its writes stay in `s`, and its reads
    /// in `renewals`, only when it passes: the first item that reads a
    /// record carries it.
    pub fn auth<V: Verifier>(
        &self,
        s: &mut dyn StateWrite,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        item: &AuthItem,
        renewals: &mut Renewals,
    ) -> Result<Result<(), Reject>, ExecError> {
        let mut tried = renewals.clone();
        let domain = &inp.start.domain;
        let out = self.with(parent, inp, |cx, env, _| {
            kept_if_passed(s, |o| {
                let items = slice::from_ref(item);
                Ok(auth::apply_items(o, cx, env, domain, items, &mut tried)?.map(|_| ()).map_err(|r| r.reject))
            })
        })??;
        if out.is_ok() {
            *renewals = tried;
        }
        Ok(out)
    }

    /// The FAULTS of a block at this slot, no item taken yet: pass it to
    /// each [`NextSlot::fault`] of one block.
    pub fn faults_block<V: Verifier>(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
    ) -> Result<FaultsBlock, ExecError> {
        self.with(parent, inp, |cx, _, _| FaultsBlock::new(cx))?
    }

    /// One FAULTS item at the block's next place (`faults::try_item`), on
    /// `s`, with `b` the block's FAULTS so far. Its writes stay in `s`
    /// only when it passes. An item that doesn't fit the section beside
    /// `b`'s items (`FaultsBlock::fits`: FAULTS' `maxItems` and `maxBytes`)
    /// is refused as OVERSIZE before any check, as a proposer skips it:
    /// `try_item` takes only an item that fits. A pool verdict, never a
    /// block's: a block past the cap is invalid by 2.4's container rule.
    pub fn fault<V: Verifier>(
        &self,
        s: &mut dyn StateWrite,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        b: &mut FaultsBlock,
        item: &Evidence,
    ) -> Result<Result<(), Reject>, ExecError> {
        if !b.fits(item) {
            return Ok(Err(Reject::new(OVERSIZE)));
        }
        self.with(parent, inp, |cx, _, _| Ok(faults::try_item(s, cx, b, item)?.map(|_| ())))?
    }

    /// One transaction at the block's next place, on `s`, `ru` TXS's RU so
    /// far: admission's steps 1 to 8, then step 9, the reservation, the
    /// handler and the charge, with the block's fees so far. With
    /// `nonce_free` its namespace's next is set to its nonce first. Its
    /// writes stay in `s`, and `ru` rises by its use, only when it is
    /// admissible; a handler that fails is admissible and charged, but for
    /// a joiner's KEY_EPOCH_COMMIT (P61 "Private groups") under `nonce_free`,
    /// which the mempool keeps only while its handler's checks pass (6.5,
    /// `private_groups::joiner_refused`).
    pub fn tx<V: Verifier>(
        &self,
        s: &mut dyn StateWrite,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        bytes: &[u8],
        nonce_free: bool,
        ru: &mut u64,
    ) -> Result<Result<(), Reject>, ExecError> {
        let rules = &self.params.rules;
        let fee_rules = fee_rules_of(rules)?;
        let at_block = chain_exec::Block { height: self.height, time_ms: self.time_ms };
        let mut used = 0u64;
        let out = self.with(parent, inp, |_, env, rosters| {
            kept_if_passed(s, |o| {
                let (a, signers, listed) = match tx::admit_listed(&*o, bytes, rules, &at_block, inp.secp) {
                    Ok(x) => x,
                    Err(Fail::Rule(r)) => return Ok(Err(r)),
                    Err(Fail::Stop(e)) => return Err(e),
                };
                // A key-epoch transaction (P61 "Private groups") spends no
                // Nonce record: its nonce is its group's epoch, and the
                // mempool holds it in a slot of its own. A proposal waits
                // for its lower indices as a nonce does (6.5): it is judged
                // as if they had landed.
                if nonce_free && a.tx.header.is_epoch_key() {
                    chain_exec::private_groups::index_free(o, &a)?;
                } else if nonce_free {
                    let (p, k, lane) = nonce::namespace(&*o, &a)?;
                    if nonce::expected(&*o, &p, &k, lane)? != a.tx.header.nonce {
                        nonce::set_next(o, &p, &k, lane, a.tx.header.nonce)?;
                    }
                }
                // The tips' account, read as the block's TXS reads the
                // naming: after FAULTS, here the state so far.
                let account = Named {
                    view: &*o,
                    rosters,
                    day: self.day,
                    through_bindings: self.rules().reads_through_bindings(),
                }
                .namer(&self.proposer)?
                .unwrap_or(ZERO32);
                let block_fees = BlockFees {
                    fee_rules: &fee_rules,
                    base_fees: self.base.clone(),
                    ru_so_far: *ru,
                    proposer: (account, self.proposer),
                };
                let ref_slots = RefSlots::at(inp.sched, self.slot).ok_or_else(gap)?;
                let step = FeeStep::new(&block_fees, signers.fee_allowance, rules).at_slot(ref_slots);
                match tx::execute_charged_in(&*o, env, rosters, &a, &signers.cosigners, &listed, &step)? {
                    TxOutcome::Executed(e) => {
                        // 6.5's joiner form: the mempool keeps a joiner's
                        // commit only while its handler's checks pass.
                        if nonce_free {
                            if let Some(r) = chain_exec::private_groups::joiner_refused(&a, &e) {
                                return Ok(Err(r));
                            }
                        }
                        used = e.fee.map_or(0, |c| c.ru_used);
                        write(o, e.diff)?;
                        Ok(Ok(()))
                    }
                    TxOutcome::Inadmissible(r) => Ok(Err(r)),
                }
            })
        })??;
        if out.is_ok() {
            *ru = ru.checked_add(used).ok_or(ExecError::Invariant("a block's RU past 2^64"))?;
        }
        Ok(out)
    }

    /// A pool's first look at one AUTH item on `s`, as the block's first
    /// (`auth::check_account`): check 1, check 2's key count and checks 6 to
    /// 10, with no signature checked and nothing written. A pool runs it
    /// before [`NextSlot::auth_signatures`], so an item from a wallet with
    /// no TDH costs a few reads.
    pub fn auth_account<V: Verifier>(
        &self,
        s: &dyn StateWrite,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        item: &Authorization,
    ) -> Result<Result<(), Reject>, ExecError> {
        self.with(parent, inp, |cx, env, _| auth::check_account(s, cx, env, item))?
    }

    /// A pool's checks 1 to 5 of one AUTH kind 1 at this slot
    /// (`auth::check_signatures_memo`), checks 4 and 5 through `memo` under
    /// the start check's registry domain, on `s` for the block's TDH day.
    pub fn auth_signatures<V: Verifier>(
        &self,
        s: &dyn StateWrite,
        parent: &Parent<'_>,
        inp: &Inputs<'_, V>,
        item: &Authorization,
        memo: &mut dyn auth::SigMemo,
    ) -> Result<Result<(), Reject>, ExecError> {
        self.with(parent, inp, |cx, _, _| auth::check_signatures_memo(s, cx, &inp.start.domain, item, memo))?
    }
}

/// `run` on an overlay over `s`; its writes go into `s` only when it
/// passes, as `faults::try_item` keeps an item's.
fn kept_if_passed<T>(
    s: &mut dyn StateWrite,
    run: impl FnOnce(&mut dyn StateWrite) -> Result<Result<T, Reject>, ExecError>,
) -> Result<Result<T, Reject>, ExecError> {
    let mut o = Overlay::new(&*s);
    let out = run(&mut o)?;
    if out.is_err() {
        return Ok(out);
    }
    let d = o.into_diff();
    write(s, d)?;
    Ok(out)
}

/// A diff's writes into `s`.
fn write(s: &mut dyn StateWrite, d: Diff) -> Result<(), ExecError> {
    for (k, v) in d {
        match v {
            Some(v) => s.set(&k, v),
            None => s.delete(&k),
        }
        .map_err(|e| ExecError::State(e.into()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
