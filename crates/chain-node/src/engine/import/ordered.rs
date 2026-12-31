//! Select the checked parent once for proposal, import and restart. A sibling
//! may be valid without being the local fork-choice head. Missing evidence
//! stops local execution and never marks another node's block invalid.
use super::{lists_key, typed, ExecError, Inputs, Native, Parent, Store, Tree};
use crate::engine::{
    ahead,
    history::{self, Bundle},
    restart,
};
use chain_block::{
    copy::Matched,
    frame::{self, Checked, SlotStep, Verdict},
};
use chain_exec::{
    count_service::{self, ArchiveSource, Recovery},
    fees::Timeline,
    ordered::{history::Lease, with_batch, Opening},
    tdh::{current_day, HeldLists},
    Fail,
};
use chain_state::{keys, State, StateCommitment};
use chain_tx::{
    block::SignedBlockHeader,
    champion_governance::{RESHARE, VOTE},
    champion_lifecycle::{self, ACT},
    envelope::{self, Admitted},
    ops::code::CHAMPION_LIST,
};
use std::{cell::OnceCell, sync::Arc};

fn missing() -> ExecError {
    ExecError::Input("accepted ordered history")
}
fn stop(f: Fail) -> ExecError {
    match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => missing(),
    }
}

struct Branch<'s, S> {
    store: &'s S,
    bundle: Bundle<'s>,
}

impl<S: Store> ArchiveSource for Branch<'_, S> {
    fn snapshot(&self, h: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)> {
        let (state, header, fields) = self.bundle.snapshot(h)?;
        (header.height == h
            && fields.height == h
            && !state.is_witness()
            && header.try_encode().is_ok()
            && header.state_commitment == fields.hash()
            && state.roots() == (fields.app_state_root, fields.registration_root))
            .then_some((state, header, fields))
    }
    fn txs(&self, h: u64) -> Option<&[Vec<u8>]> {
        self.bundle.txs(h)
    }
    fn crossing(&self, ms: u64) -> Option<u64> {
        self.bundle.crossing(ms)
    }
    fn before_txs(&self, h: u64) -> Option<&State> {
        self.bundle.before_transactions(h)
    }
    fn held(&self, h: u64, before: bool) -> Option<Arc<HeldLists>> {
        let selected = if before { self.before_txs(h)? } else { self.snapshot(h)?.0 };
        self.lists(selected).map(Arc::new)
    }
    // No separate seal is persisted in this store. The count service
    // reconstructs it from the authenticated opening and crossing above.
}

impl<S: Store> Branch<'_, S> {
    fn lists(&self, state: &State) -> Option<HeldLists> {
        let Some(roots) = current_day(state).ok()? else { return Some(HeldLists::new()) };
        let d = typed::get::<typed::TdhDay, _>(state, &keys::tdh_day(roots.day)).ok()?;
        let key = lists_key(&restart::item_of(roots.day, &d));
        ahead::one_day(roots.day, self.store.tdh_read(roots.day, &key).ok()??, &roots)
    }

    /// Only use crossings on this branch. Replay the accepted block up to
    /// its first transaction when the close coincides with its slot.
    fn prepare(&self, height: u64, inp: &Inputs<'_, Native>, crossings: Vec<u64>) -> Result<(), ExecError> {
        for h in crossings {
            if h >= height {
                return Err(missing());
            }
            if self.before_txs(h).is_some() {
                continue;
            }
            let (end, head, _) = self.snapshot(h).ok_or_else(missing)?;
            let (base, prior, _) = self.snapshot(h.checked_sub(1).ok_or_else(missing)?).ok_or_else(missing)?;
            if prior.block_root() != head.parent_root {
                return Err(missing());
            }
            let old = self.lists(base).ok_or_else(missing)?;
            let end = self.lists(end).ok_or_else(missing)?;
            let prior = ahead::WithDay { base: inp.tdh, day: &old };
            let day = ahead::WithDay { base: &prior, day: &end };
            let rosters = history::Rosters::new(self.store, &self.bundle);
            let historical = Inputs { tdh: &day, rosters: &rosters, ..*inp };
            self.bundle.replay_before_transactions(h, self.store, &historical)?;
            self.before_txs(h).ok_or_else(missing)?;
        }
        Ok(())
    }
}

// Both advancing a count and settling an ACT payment can use a past
// crossing. An open never needs to reconstruct an earlier paid result.
fn needs_archive(item: &Admitted) -> bool {
    use champion_lifecycle::voted;
    match (item.tx.op_type, item.tx.op_version) {
        (VOTE, 2) => true,
        (ACT, voted::VERSION) => voted::parse(&item.tx.body).is_ok_and(|body| body.phase == voted::PAY),
        _ => false,
    }
}

pub(crate) fn needs_history(kind: u16, version: u16) -> bool {
    matches!((kind, version), (ACT, 3 | 4) | (RESHARE, 3) | (CHAMPION_LIST, 1) | (VOTE, 1 | 2))
}

pub(crate) fn needs_history_under(rules: &chain_tx::Rules, kind: u16, version: u16) -> bool {
    needs_history(kind, version)
        || ((kind, version) == (chain_tx::actions::FOLLOW, 1) && chain_tx::actions::store_profile(rules))
}

pub(crate) struct Selected<'a, 't> {
    pub(crate) timeline: &'a Timeline<'t>,
    pub(crate) opening: Opening<'a>,
    pub(crate) rosters: &'a dyn chain_exec::consensus::RosterStore,
    pub(crate) archive: Option<&'a Recovery<'a>>,
}

/// A repair starts again from the parent. No result is usable beyond
/// the caller's immutable borrow of the engine and this exact body.
pub(crate) fn run<S: Store, T>(
    tree: &Tree,
    store: &S,
    parent: &Parent<'_>,
    slot: u64,
    inp: &Inputs<'_, Native>,
    raw: &[Vec<u8>],
    run: impl FnOnce(Option<Selected<'_, '_>>) -> Result<T, ExecError>,
) -> Result<T, ExecError> {
    let rules = inp.sched.rules_at(slot).ok_or_else(missing)?;
    if !rules.joint_19() {
        return run(None);
    }
    // A lookup only. The frame still admits the entire TXS section
    // and checks all authorizations at their actual execution positions.
    let items: Vec<_> = raw
        .iter()
        .map_while(|bytes| envelope::admit(bytes, rules).ok())
        .filter(|a| needs_history_under(rules, a.tx.op_type, a.tx.op_version))
        .collect();
    if items.is_empty() {
        return run(None);
    }
    let bundle = history::capture_at(tree, store, parent, inp.sched, &items, slot)?.ok_or_else(missing)?;
    selected(&Branch { store, bundle }, parent, slot, inp, &items, run)
}

/// Share the accepted branch only within one immutable shell batch. The
/// parent, schedule and slot cannot change during this borrow. Each trial
/// still opens its own view, recovery, timeline and single-use lease.
pub(crate) struct PoolHistory<'a, S> {
    tree: &'a Tree,
    store: &'a S,
    parent: &'a Parent<'a>,
    slot: u64,
    inp: &'a Inputs<'a, Native>,
    captured: OnceCell<Result<Branch<'a, S>, ExecError>>,
}

impl<'a, S: Store> PoolHistory<'a, S> {
    pub(crate) fn new<P: Clone + Ord + core::fmt::Debug>(
        engine: &'a crate::engine::Engine<S, P>,
        parent: &'a Parent<'a>,
        slot: u64,
        inp: &'a Inputs<'a, Native>,
    ) -> Result<Self, ExecError> {
        let tree = engine.tree();
        if tree.head() != parent.root
            || !core::ptr::eq(parent.state, tree.head_state())
            || !core::ptr::eq(inp.sched, engine.sched())
            || slot <= parent.slot
        {
            return Err(missing());
        }
        Ok(Self { tree, store: engine.store(), parent, slot, inp, captured: OnceCell::new() })
    }

    /// Pool judging can skip an invalid lower nonce and still inspect later
    /// entries. Only the judge decides which receipts count.
    pub(crate) fn run<T>(
        &self,
        raw: &[&[u8]],
        run: impl FnOnce(Option<Selected<'_, '_>>) -> Result<T, ExecError>,
    ) -> Result<T, ExecError> {
        let rules = self.inp.sched.rules_at(self.slot).ok_or_else(missing)?;
        if !rules.joint_19() {
            return run(None);
        }
        let items: Vec<_> = raw
            .iter()
            .filter_map(|bytes| envelope::admit(bytes, rules).ok())
            .filter(|a| needs_history_under(rules, a.tx.op_type, a.tx.op_version))
            .collect();
        if items.is_empty() {
            return run(None);
        }
        // Capture the complete branch, independent of this trial's candidates.
        // A failed capture stays unavailable until the next shell batch.
        let branch = self.captured.get_or_init(|| {
            let bundle = history::capture_at(self.tree, self.store, self.parent, self.inp.sched, &[], self.slot)?
                .ok_or_else(missing)?;
            Ok(Branch { store: self.store, bundle })
        });
        selected(branch.as_ref().map_err(Clone::clone)?, self.parent, self.slot, self.inp, &items, run)
    }
}

fn selected<S: Store, T>(
    branch: &Branch<'_, S>,
    parent: &Parent<'_>,
    slot: u64,
    inp: &Inputs<'_, Native>,
    items: &[Admitted],
    run: impl FnOnce(Option<Selected<'_, '_>>) -> Result<T, ExecError>,
) -> Result<T, ExecError> {
    let at = inp.sched.slot_start_ms(slot).ok_or_else(missing)?;
    let height = parent.height.checked_add(1).ok_or_else(missing)?;
    let archive = if items.iter().any(needs_archive) {
        let crossings = count_service::required_crossings(parent.state, height, at, inp.sched, branch, items)?;
        branch.prepare(height, inp, crossings)?;
        Some(count_service::recover(parent.state, &parent.root, height, at, inp.sched, branch)?.ok_or_else(missing)?)
    } else {
        None
    };
    branch.bundle.recover_lists(branch.store, inp.bls)?;
    with_recovered(branch, parent, inp, at, archive.as_ref(), |checked| run(Some(checked)))
}

fn with_recovered<S: Store, T>(
    branch: &Branch<'_, S>,
    parent: &Parent<'_>,
    inp: &Inputs<'_, Native>,
    at: u64,
    archive: Option<&Recovery<'_>>,
    run: impl FnOnce(Selected<'_, '_>) -> Result<T, ExecError>,
) -> Result<T, ExecError> {
    let b = &branch.bundle;
    let accepted = b.items();
    let frames = b.frames(&accepted)?;
    let view = b.view()?;
    let timeline =
        Timeline::open(&view, b.checkpoint(), parent.state, at, b.first_slot(), &frames).ok_or_else(missing)?;
    let mut lease =
        Lease::bind(&timeline, &parent.root, parent.height, at, parent.state, inp.sched, b.numbered(parent.height))
            .map_err(stop)?;
    let opening = with_batch(&mut lease).map_err(stop)?;
    let rosters = history::Rosters::new(branch.store, b);
    let result = run(Selected { rosters: &rosters, timeline: &timeline, opening, archive });
    if view.proof_failure() {
        return Err(missing());
    }
    result
}

/// Reopen a preflighted creation without rereading the approved branch in
/// the proposal slot. Neither POST nor any ordinary pooled item uses it.
pub(crate) fn with_store_path<S: Store, T>(
    path: history::StorePath,
    store: &S,
    parent: &Parent<'_>,
    slot: u64,
    inp: &Inputs<'_, Native>,
    run: impl FnOnce(Selected<'_, '_>) -> Result<T, ExecError>,
) -> Result<T, ExecError> {
    let bundle = path.resume(inp.sched, parent).ok_or_else(missing)?;
    // Preflight completed list and wake recovery on this precise parent.
    // A missing wake stays missing. Do not repeat a failed lookup on disk.
    let at = inp.sched.slot_start_ms(slot).ok_or_else(missing)?;
    with_recovered(&Branch { store, bundle }, parent, inp, at, None, run)
}

pub(crate) enum StorePlan {
    Creation(Box<history::StorePath>),
    Posting,
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> crate::engine::Engine<S, P> {
    /// A local storage offer must execute successfully on the selected
    /// parent. An ordinary signed anchor alone cannot authorize a wake.
    pub(crate) fn check_storage_envelope(
        &self,
        head: &chain_tx::hash::B32,
        slot: u64,
        tx: &[u8],
        attachment: &[u8],
        until: std::time::Instant,
    ) -> Result<Option<StorePlan>, ExecError> {
        let Some(rules) = self.sched().rules_at(slot) else { return Ok(None) };
        if self.tree().head() != *head || !chain_block::store_sidecar::matches_transaction(tx, rules, attachment) {
            return Ok(None);
        }
        let state = self.tree().head_state();
        let parent = self.tree().parent(head, state).ok_or_else(missing)?;
        let block = chain_exec::Block {
            height: parent.height.checked_add(1).ok_or_else(missing)?,
            time_ms: self.sched().slot_start_ms(slot).ok_or_else(missing)?,
        };
        let (a, _) = match chain_exec::tx::admit_signed_at(state, tx, rules, &block, &Native) {
            Ok(a) => a,
            Err(Fail::Rule(_)) => return Ok(None),
            Err(Fail::Stop(e)) => return Err(e),
        };
        let checked = self.selected_preview(head, slot, Some(until), |parent, inp, next, timeline, branch, at| {
            let b = &branch.bundle;
            let mut lease =
                Lease::bind(timeline, head, parent.height, at, parent.state, inp.sched, b.numbered(parent.height))
                    .map_err(stop)?;
            let opening = with_batch(&mut lease).map_err(stop)?;
            Ok(Ok(next.store_tx(parent, inp, tx, attachment, timeline, opening)?
                && b.preview_store(branch.store, slot, &a, attachment, inp.bls, until)?))
        })?;
        let Some((true, bundle)) = checked else { return Ok(None) };
        Ok(Some(if a.tx.op_type == ACT {
            StorePlan::Creation(Box::new(bundle.stage_store()))
        } else {
            StorePlan::Posting
        }))
    }

    /// Inspect a proposed committee member action on this engine's selected
    /// parent. Nothing here can submit a transaction, authorize a missing
    /// signature or convert the draft to an admitted transaction.
    pub fn check_member_draft(
        &self,
        head: &chain_tx::hash::B32,
        slot: u64,
        draft: &envelope::MemberDraft,
        role: u8,
        key: &chain_tx::hash::B32,
    ) -> Result<Option<chain_exec::ordered::MemberCheck>, ExecError> {
        let Some(rules) = self.sched().rules_at(slot) else { return Ok(None) };
        if draft.signed_tx().network_id != rules.network_id {
            return Ok(None);
        }
        self.with_selected_preview(head, slot, |parent, inp, next, timeline, branch, at| {
            let height = parent.height.checked_add(1).ok_or_else(missing)?;
            let crossings = count_service::member_crossings(parent.state, height, at, inp.sched, branch, draft)?;
            branch.prepare(height, inp, crossings)?;
            let archive =
                count_service::recover(parent.state, head, height, at, inp.sched, branch)?.ok_or_else(missing)?;
            Ok(next.member(parent, inp, draft, timeline, role, key, Some(&archive)).and_then(|check| {
                if check.parent_root() == *head
                    && check.key_id() == *key
                    && check.candidate() == draft.tx_id()
                    && check.role() == role
                {
                    Ok(check)
                } else {
                    Err(Fail::Stop(missing()))
                }
            }))
        })
    }

    /// Read a complete endorsed action before the wallet signs its outer
    /// envelope. Only the closed wallet parser may supply evidence here.
    /// A member request or unendorsed mask cannot enter this path.
    pub fn check_wallet_draft(
        &self,
        head: &chain_tx::hash::B32,
        slot: u64,
        raw_unsigned: &[u8],
        tx_id: &chain_tx::hash::B32,
    ) -> Result<Option<chain_exec::ordered::WalletCheck>, ExecError> {
        let Some(rules) = self.sched().rules_at(slot) else { return Ok(None) };
        if !rules.joint_19() || self.tree().head() != *head {
            return Ok(None);
        }
        let Ok(draft) = envelope::inspect_wallet_draft(raw_unsigned, rules) else { return Ok(None) };
        if draft.tx_id() != *tx_id || draft.signed_tx().network_id != rules.network_id {
            return Ok(None);
        }
        self.with_selected_preview(head, slot, |parent, inp, next, timeline, _, _| {
            Ok(next.wallet(parent, inp, &draft, timeline).and_then(|check| {
                if check.parent_root() == *head && check.candidate() == *tx_id && check.slot() == slot {
                    Ok(check)
                } else {
                    Err(Fail::Stop(missing()))
                }
            }))
        })
    }

    // Public projections have distinct input and output types. The only
    // shared data is the engine's immutable selection and slot prefix.
    fn with_selected_preview<R>(
        &self,
        head: &chain_tx::hash::B32,
        slot: u64,
        inspect: impl FnOnce(
            &Parent<'_>,
            &Inputs<'_, Native>,
            &chain_block::frame::judge::NextSlot,
            &Timeline<'_>,
            &Branch<'_, S>,
            u64,
        ) -> Result<Result<R, Fail>, ExecError>,
    ) -> Result<Option<R>, ExecError> {
        self.selected_preview(head, slot, None, inspect).map(|r| r.map(|(checked, _)| checked))
    }

    fn selected_preview<R>(
        &self,
        head: &chain_tx::hash::B32,
        slot: u64,
        until: Option<std::time::Instant>,
        inspect: impl FnOnce(
            &Parent<'_>,
            &Inputs<'_, Native>,
            &chain_block::frame::judge::NextSlot,
            &Timeline<'_>,
            &Branch<'_, S>,
            u64,
        ) -> Result<Result<R, Fail>, ExecError>,
    ) -> Result<Option<(R, Bundle<'_>)>, ExecError> {
        use chain_block::frame::judge::NextSlot;
        let tree = self.tree();
        let sched = self.sched();
        if tree.head() != *head {
            return Ok(None);
        }
        let parent = tree.parent(head, tree.head_state()).ok_or_else(missing)?;
        let rules = sched.rules_at(slot).ok_or_else(missing)?;
        if slot <= parent.slot || !rules.joint_19() {
            return Ok(None);
        }
        let at = sched.slot_start_ms(slot).ok_or_else(missing)?;
        let store = self.store();
        let bundle = history::capture_before(tree, store, &parent, sched, slot, until)?.ok_or_else(missing)?;
        let branch = Branch { store, bundle };
        let b = &branch.bundle;
        b.recover_lists_before(store, self.bls(), until)?;
        let rosters = history::Rosters::new(store, b);
        let inp =
            Inputs { sched, rosters: &rosters, bls: self.bls(), secp: &Native, tdh: self.tdh(), start: self.start() };
        let accepted = b.items();
        let frames = b.frames(&accepted)?;
        history::check_time(until)?;
        let view = b.view()?;
        let timeline =
            Timeline::open(&view, b.checkpoint(), parent.state, at, b.first_slot(), &frames).ok_or_else(missing)?;
        if !timeline.bound(head, parent.height, at, parent.state, sched) {
            return Err(missing());
        }
        let step = frame::slot_step(&parent, slot, &inp)?;
        let Ok(next) = NextSlot::new(&parent, &step, &inp)? else { return Ok(None) };

        history::check_time(until)?;
        let result = inspect(&parent, &inp, &next, &timeline, &branch, at)?;
        if view.proof_failure() {
            return Err(missing());
        }
        match result {
            Ok(check) => Ok(Some((check, branch.bundle))),
            Err(Fail::Rule(_)) => Ok(None),
            Err(Fail::Stop(error)) => Err(error),
        }
    }
}

pub(super) fn judge<S: Store>(
    tree: &Tree,
    store: &S,
    parent: &Parent<'_>,
    m: &Matched,
    step: Box<SlotStep>,
    checked: Checked<'_>,
    inp: &Inputs<'_, Native>,
) -> Result<Verdict, ExecError> {
    let raw = m.block().body.section(chain_block::codec::SEC_TXS).map_or(&[][..], |s| s.items.as_slice());
    run(tree, store, parent, step.slot(), inp, raw, |order| match order {
        Some(o) => frame::execute_ordered_with_recovery(
            parent,
            step,
            checked,
            Some(o.timeline),
            &Inputs { rosters: o.rosters, ..*inp },
            o.opening,
            o.archive,
        ),
        None => frame::execute(parent, step, checked, inp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_only_the_selected_champion_versions() {
        for (code, versions) in
            [(ACT, &[3, 4][..]), (RESHARE, &[3][..]), (CHAMPION_LIST, &[1][..]), (VOTE, &[1, 2][..]), (0, &[][..])]
        {
            for v in 0..=6 {
                assert_eq!(needs_history(code, v), versions.contains(&v));
            }
        }
    }
}
