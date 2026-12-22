//! On-demand reconstruction from the selected local chain. No queue,
//! future work, paid cursor or state transition exists in SYSTEM.
use super::super::super::membership::snapshot::{retained::Frame, Point};
use super::*;
use crate::{tdh::HeldLists, ExecError};
use chain_state::{State, StateCommitment, StateView};
use chain_tx::{
    block::SignedBlockHeader,
    champion_governance as governance,
    champion_lifecycle::{self, voted},
    envelope::{Admitted, MemberDraft, SignedTx},
    schedule::Schedule,
};
use std::{collections::BTreeSet, sync::Arc};

/// Implemented by the node's accepted-branch archive. Returned heights,
/// prefixes and lists must all belong to the same checked local chain.
pub trait ArchiveSource {
    fn snapshot(&self, height: u64) -> Option<(&State, &SignedBlockHeader, &StateCommitment)>;
    fn txs(&self, height: u64) -> Option<&[Vec<u8>]>;
    fn crossing(&self, close_ms: u64) -> Option<u64>;
    fn before_txs(&self, height: u64) -> Option<&State>;
    fn held(&self, height: u64, before_txs: bool) -> Option<Arc<HeldLists>>;
}

/// Cannot be constructed from a transaction or transferred across forks.
pub struct Recovery<'a> {
    parent: B32,
    height: u64,
    at: u64,
    schedule: &'a Schedule,
    source: &'a dyn ArchiveSource,
}

fn missing() -> ExecError {
    ExecError::Input("accepted count history")
}

fn candidate(a: &Admitted) -> Option<B32> {
    let tx = &a.tx;
    match (tx.op_type, tx.op_version) {
        (governance::VOTE, 2) => governance::advance(&tx.body).ok().map(|body| body.vote),
        (champion_lifecycle::ACT, voted::VERSION) => {
            voted::parse(&tx.body).ok().filter(|body| body.phase == voted::PAY).map(|body| body.vote)
        }
        _ => None,
    }
}

/// Materialize exact historical prefixes only when referenced by the
/// supplied ordinary transactions. Invalid proposals still reach normal
/// transaction rejection. No user input can request an arbitrary height.
pub fn required_crossings(
    parent: &State,
    height: u64,
    at_ms: u64,
    schedule: &Schedule,
    source: &dyn ArchiveSource,
    candidates: &[Admitted],
) -> Result<Vec<u64>, ExecError> {
    crossings(parent, height, at_ms, schedule, source, candidates.iter().filter_map(candidate))
}

/// Quote only the historical inputs of a member's draft. This lookup
/// neither admits the draft nor authorizes its payment.
pub fn member_crossings(
    parent: &State,
    height: u64,
    at_ms: u64,
    schedule: &Schedule,
    source: &dyn ArchiveSource,
    draft: &MemberDraft,
) -> Result<Vec<u64>, ExecError> {
    let tx = draft.signed_tx();
    let vote = match (tx.op_type, tx.op_version) {
        // An admitted member draft has a zero committee aggregate. Use
        // the draft grammar without synthesizing individual signatures.
        (champion_lifecycle::ACT, voted::VERSION) => {
            voted::parse_draft(&tx.body).ok().filter(|body| body.phase == voted::PAY).map(|body| body.vote)
        }
        _ => None,
    };
    crossings(parent, height, at_ms, schedule, source, vote.into_iter())
}

fn crossings(
    parent: &State,
    height: u64,
    at_ms: u64,
    schedule: &Schedule,
    source: &dyn ArchiveSource,
    candidates: impl Iterator<Item = B32>,
) -> Result<Vec<u64>, ExecError> {
    let now = schedule.slot_at_ms(at_ms).ok_or_else(missing)?;
    if schedule.rules_at(now).ok_or_else(missing)?.version < 19 {
        return Ok(Vec::new());
    }
    let mut found = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for id in candidates {
        if !seen.insert(id) {
            continue;
        }
        let Some(raw) = parent.get(&opening_key(&id)).map_err(AccessError::State)? else {
            continue;
        };
        let lock = Opening::parse(&raw)?;
        let prior = height.checked_sub(1).ok_or_else(missing)?;
        if lock.close >= at_ms || source.snapshot(prior).ok_or_else(missing)?.2.native_time < lock.close {
            continue;
        }
        let h = source.crossing(lock.close).ok_or_else(missing)?;
        if h <= lock.position.height || h >= height {
            return Err(ExecError::Invariant("non-historical count close"));
        }
        let (_, header, fields) = source.snapshot(h).ok_or_else(missing)?;
        if fields.native_time < lock.close || header.height != h || fields.height != h {
            return Err(ExecError::Invariant("invalid count close"));
        }
        if fields.native_time == lock.close {
            found.insert(h);
        }
    }
    Ok(found.into_iter().collect())
}

pub fn recover<'a>(
    parent: &State,
    root: &B32,
    height: u64,
    at_ms: u64,
    schedule: &'a Schedule,
    source: &'a dyn ArchiveSource,
) -> Result<Option<Recovery<'a>>, ExecError> {
    let now = schedule.slot_at_ms(at_ms).ok_or_else(missing)?;
    if schedule.rules_at(now).ok_or_else(missing)?.version < 19 {
        return Ok(None);
    }
    let prior = height.checked_sub(1).ok_or_else(missing)?;
    let (view, header, fields) = source.snapshot(prior).ok_or_else(missing)?;
    if *root == ZERO32
        || header.height != prior
        || fields.height != prior
        || header.try_encode().is_err()
        || header.block_root() != *root
        || fields.hash() != header.state_commitment
        || view.is_witness()
        || parent.is_witness()
        || view.roots() != parent.roots()
        || parent.roots() != (fields.app_state_root, fields.registration_root)
        || schedule.slot_start_ms(header.slot) != Some(fields.native_time)
        || schedule.slot_start_ms(now) != Some(at_ms)
        || header.slot >= now
    {
        return Err(ExecError::Invariant("count recovery branch mismatch"));
    }
    Ok(Some(Recovery { parent: *root, height, at: at_ms, schedule, source }))
}

impl Recovery<'_> {
    /// Validate the same selected predecessor and rules as the executing
    /// frame. Matching state roots alone cannot distinguish two siblings.
    pub fn matches(&self, parent: &B32, parent_height: u64, to: u64, schedule: &Schedule) -> bool {
        self.parent == *parent
            && parent_height.checked_add(1) == Some(self.height)
            && self.schedule.slot_start_ms(to) == Some(self.at)
            && schedule.slot_start_ms(to) == Some(self.at)
            && self.schedule.activated(to) == schedule.activated(to)
    }

    fn verify_open(&self, lock: &Opening, cx: &Cx<'_>) -> Result<(), Fail> {
        let position = lock.position;
        require(
            self.height == cx.block.height
                && self.at == cx.block.time_ms
                && position.height < self.height
                && self.parent != ZERO32,
            codes::FIELD_RULE,
        )?;
        let raw = self
            .source
            .txs(position.height)
            .ok_or_else(missing)?
            .get(usize::from(lock.ordinal))
            .ok_or_else(invariant)?;
        let (_, header, fields) = self.source.snapshot(position.height).ok_or_else(missing)?;
        let rules = self.schedule.rules_at(header.slot).ok_or_else(missing)?;
        let tx = SignedTx::decode_admitted(raw, rules).map_err(|_| invariant())?;
        if header.height != position.height
            || fields.height != position.height
            || fields.hash() != header.state_commitment
            || fields.native_time != position.at
            || tx.header.principal != position.principal
            || tx.network_id != rules.network_id
            || tx.tx_id().map_err(|_| invariant())? != position.tx
        {
            return Err(invariant());
        }
        Ok(())
    }

    pub(super) fn open(&self, state: &dyn StateWrite, cx: &Cx<'_>, id: &B32, for_pay: bool) -> Result<Ready, Fail> {
        let read = cx.params.rules.prices();
        cx.meter.add(read.read().max(read.absent()))?;
        let raw = state
            .get(&opening_key(id))
            .map_err(AccessError::State)?
            .ok_or_else(|| Fail::field(codes::FIELD_RULE, 0))?;
        let lock = Opening::parse(&raw)?;
        require(lock.position.height < self.height && lock.close < cx.block.time_ms, codes::FIELD_RULE)?;
        let (domain, plan, rate, terms) = indexed::load(state, cx, id)?;
        let now = slot(cx, cx.block.time_ms)?;
        let first = crossing(cx, domain.binding.closes)?.checked_add(1).ok_or_else(invariant)?;
        require(
            direct(&plan)
                && digest(&domain)? == *id
                && terms.before_transactions
                && lock.close == domain.binding.closes
                && lock.position.at == domain.binding.opens
                && lock.receipt == terms.commitment(&domain, &plan, rate)?
                && lock.position.principal == plan.owner
                && first == plan.close_slot
                && now >= first
                && plan.asset == cx.params.currency_asset
                && (!for_pay || now < plan.cutoff),
            codes::FIELD_RULE,
        )?;
        self.verify_open(&lock, cx)?;
        let prev = self.height.checked_sub(1).ok_or_else(invariant)?;
        let (_, tip, tc) = self.source.snapshot(prev).ok_or_else(missing)?;
        if tip.try_encode().is_err() || tip.block_root() != self.parent || tc.hash() != tip.state_commitment {
            return Err(invariant());
        }
        // The first post-gap block cannot certify its own prefix.
        require(tc.native_time >= lock.close, codes::FIELD_RULE)?;
        let h = self.source.crossing(lock.close).ok_or_else(missing)?;
        let prior = h.checked_sub(1).ok_or_else(invariant)?;
        if lock.position.height > prior || h >= self.height {
            return Err(invariant());
        }
        let (before, a, ac) = self.source.snapshot(prior).ok_or_else(missing)?;
        let (after, b, bc) = self.source.snapshot(h).ok_or_else(missing)?;
        if a.height != prior
            || b.height != h
            || b.try_encode().is_err()
            || ac.native_time >= lock.close
            || lock.close > bc.native_time
        {
            return Err(invariant());
        }
        let exact = bc.native_time == lock.close;
        let prefix = if exact { Some(self.source.before_txs(h).ok_or_else(missing)?) } else { None };
        let lists = self.source.held(if exact { h } else { prior }, exact).ok_or_else(missing)?;
        let frame = Frame {
            tip: b.block_root(),
            schedule: self.schedule,
            parent: Point { header: a, fields: ac },
            crossing: Point { header: b, fields: bc },
            parent_state: before,
            crossing_state: after,
            before_transactions: prefix,
            lists: &lists,
        };
        let snapshot = live::paid_close(&domain, &plan, rate, &terms, u64::from(lock.ordinal), &frame, cx.meter)?;
        Ok(Ready { domain, plan, rate, terms, snapshot })
    }
}

#[cfg(test)]
mod fixture;
#[cfg(test)]
pub(crate) use fixture::Fixture;
#[cfg(test)]
mod tests;
