//! D272 single-principal batch execution. The typed preflight and execution
//! have no entry point in the active release schedule.
use super::{decisions, polls, rating, Cx};
use crate::error::{ExecError, Fail};
use crate::signer::Signer;
use crate::typed::{self, AddressBinding, Decision, Principal, VoterBudget};
use chain_state::state::StateView;
#[cfg(test)]
use chain_state::Overlay;
use chain_state::{keys, records};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::mixed::{self, MixedRequest};
use chain_tx::ops::Op;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Denied(Reject),
    Attempt(Fail),
}
impl From<ExecError> for Verdict {
    fn from(e: ExecError) -> Self {
        Self::Attempt(Fail::Stop(e))
    }
}

#[cfg(test)]
pub(crate) fn preview_check<V: StateView + ?Sized>(s: &V, cx: &Cx<'_>, batch: &MixedRequest) -> Result<(), Verdict> {
    if !preflight(s, cx, batch)? || batch.entries.iter().any(|o| matches!(o, Op::PollBallotSet(_))) {
        return Err(Verdict::Attempt(Fail::Stop(ExecError::unsupported_op(0x0606))));
    }
    Ok(())
}

// A bad failure classification is an executor invariant. It must never
// turn an admission rejection into a charged outcome.
pub(crate) fn attempt(error: Fail, index: usize) -> Verdict {
    let fail = match error {
        Fail::Rule(r)
            if r.code == codes::OK
                || codes::is_inadmissible_signed(mixed::MIXED_REQUEST, 1, r.code)
                || !codes::REGISTRY.iter().any(|&(code, _)| code == r.code) =>
        {
            Fail::Stop(ExecError::Invariant("mixed failure is not a chargeable handler result"))
        }
        Fail::Rule(r) => match mixed::at_item(r, index) {
            Some(item) => Fail::Rule(item),
            None => Fail::Stop(ExecError::Invariant("mixed item failure needs a scalar field")),
        },
        stop => stop,
    };
    Verdict::Attempt(fail)
}

#[cfg(test)]
fn preflight<V: StateView + ?Sized>(s: &V, cx: &Cx<'_>, batch: &MixedRequest) -> Result<bool, Verdict> {
    let Signer::Wallet { address } = cx.signer else {
        return Err(Verdict::Denied(Reject::new(codes::FIELD_RULE)));
    };
    if !cx.cosigners.is_empty() || !cx.signed.is_empty() {
        return Err(Verdict::Denied(Reject::new(codes::FIELD_RULE)));
    }
    eligibility(s, cx.header, &cx.params.rules, batch, address)
}

fn eligibility<V: StateView + ?Sized>(
    s: &V,
    h: &chain_tx::header::TxHeader,
    r: &chain_tx::rules::Rules,
    batch: &MixedRequest,
    address: &[u8; 20],
) -> Result<bool, Verdict> {
    let reject = || Verdict::Denied(Reject::new(codes::FIELD_RULE));
    if !r.joint_19()
        || h.rule_version != r.version
        || h.key_type != 1
        || h.key_id != address_word(address)
        || h.principal == ZERO32
        || h.auth_ref != ZERO32
    {
        return Err(reject());
    }
    let p = &h.principal;
    let principal = typed::get::<Principal, _>(s, &keys::principal(p))?;
    let link = typed::get::<AddressBinding, _>(s, &keys::address_binding(address))?;
    if principal.status != Principal::ACTIVE
        || principal.kind != Principal::PERSON
        || principal.is_champion()
        || link.principal_id != *p
        || records::exists(s, &keys::account_policy(p)).map_err(ExecError::from)?
        || records::exists(s, &keys::account_policy(&h.key_id)).map_err(ExecError::from)?
    {
        return Err(reject());
    }
    batch.check(h, r).map_err(Verdict::Denied)?;
    let mut can_share = true;
    for (i, o) in batch.entries.iter().enumerate() {
        if let Op::VoteSet(v) = o {
            let d = typed::get::<Decision, _>(s, &keys::decision(&v.decision_id))?;
            let b = typed::get::<VoterBudget, _>(s, &keys::voter_budget(p, &v.decision_id))?;
            // Only a pure, complete PUBLISHED RANK sweep is reusable.
            // APPROVE can change eligibility, release prior votes or end the decision.
            use crate::decisions::{status, APPROVE, RANK};
            let closed = matches!(d.status, status::ENDED | status::ARCHIVED);
            can_share &= d.status == status::PUBLISHED && d.config.kind == RANK;
            if (!matches!(d.config.kind, RANK | APPROVE))
                || (d.status != status::PUBLISHED && !(closed && v.amount == 0))
                || b.active_votes > u32::from(r.max_votes_per_voter)
            {
                return Err(Verdict::Denied(Reject::field(codes::FIELD_RULE, 1, (i + 1) as u32)));
            }
        }
    }
    Ok(can_share)
}

/// Run before nonce, reservation or handler writes. The ordinary wallet,
/// membership and fee checks in step nine still apply.
pub(crate) fn check<V: StateView + ?Sized>(
    s: &V,
    tx: &chain_tx::SignedTx,
    rules: &chain_tx::rules::Rules,
    batch: &MixedRequest,
) -> Result<(), Fail> {
    let h = &tx.header;
    let deny = || Fail::Rule(Reject::new(codes::FIELD_RULE));
    if (tx.op_type, tx.op_version) != (mixed::MIXED_REQUEST, mixed::VERSION)
        || !rules.accepts_op(tx.op_type, tx.op_version)
        || h.fee_mode != 3
        || h.sponsor_ref != ZERO32
        || h.key_id == ZERO32
        || !matches!(tx.signatures.as_slice(), [signer]
            if signer.key_type == 1 && signer.role == chain_tx::header::ROLE_SIGNER)
    {
        return Err(deny());
    }
    let address = chain_tx::hash::word_address(&h.key_id).ok_or_else(deny)?;
    // The ordinary Step 9 import checks apply before reading child state.
    // A mixed request always names a principal, so identity is common.
    // Preserve the scalar gates' precedence and free aggregate denials.
    crate::import::gate(s, rules, &h.principal, tx.op_type)?;
    if let Some(child) = batch.entries.iter().find(|child| crate::waves::gated(rules, child)) {
        crate::waves::gate(s, rules, child)?;
    }
    for child in &batch.entries {
        crate::ptdh::gate(s, rules, child)?;
    }
    eligibility(s, h, rules, batch, &address).map_err(|v| match v {
        Verdict::Denied(rejection) => Fail::Rule(rejection),
        Verdict::Attempt(reason) => reason,
    })?;
    if !matches!(crate::approvals::side_of(s, &address)?, Some(crate::approvals::Side::Key))
        || crate::champions::of_signer(s, rules, &h.principal, Some(address))?.is_some()
    {
        return Err(deny());
    }
    Ok(())
}

/// Only step ten owns this metered journal. On any failure the transaction
/// layer drops it and resets the ordinal. Each vote uses its scalar walk.
pub(crate) fn execute(
    s: &mut dyn chain_state::state::StateWrite,
    cx: &Cx<'_>,
    batch: &MixedRequest,
) -> Result<(), Fail> {
    if !matches!(cx.signer, Signer::Wallet { address } if cx.header.key_id == address_word(address))
        || !cx.cosigners.is_empty()
        || !cx.signed.is_empty()
    {
        return Err(ExecError::Invariant("mixed signer changed after admission").into());
    }
    let mut ballots = std::collections::BTreeSet::new();
    for (index, child) in batch.entries.iter().enumerate() {
        let result = match child {
            Op::RatingSet(o) => rating::set(s, cx, o),
            Op::VoteSet(o) => decisions::vote_set(s, cx, o),
            Op::PollBallotSet(o) => {
                polls::ballot_once(s, cx, o, &mut crate::waves::Reader::new(cx), Some(&mut ballots))
            }
            _ => return Err(ExecError::unsupported_op(child.code()).into()),
        };
        if cx.meter.out_of_work() {
            return Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED)));
        }
        if let Err(error) = result {
            return Err(match attempt(error, index) {
                Verdict::Attempt(failure) => failure,
                Verdict::Denied(_) => ExecError::Invariant("mixed rejection after reservation").into(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
/// The caller supplies a verified principal context. A failed execution keeps
/// the meter, but neither the item writes nor the tentative block ordinal.
pub(crate) fn run<V: StateView + ?Sized>(
    s: &mut Overlay<'_, V>,
    cx: &Cx<'_>,
    batch: &MixedRequest,
) -> Result<Vec<(usize, u16)>, Verdict> {
    let can_share = preflight(&*s, cx, batch)?;
    let mark = cx.entry_ordinal.mark();
    let mut inner = Overlay::new(&*s);
    let mut sweeps = decisions::rank_trial::Sweeps::default();
    let mut ballots = std::collections::BTreeSet::new();
    let mut applied = Vec::new();
    for (i, o) in batch.entries.iter().enumerate() {
        let result = match o {
            Op::RatingSet(a) => {
                sweeps = decisions::rank_trial::Sweeps::default();
                rating::set(&mut inner, cx, a)
            }
            Op::VoteSet(v) if !can_share => decisions::vote_set(&mut inner, cx, v),
            Op::VoteSet(v) => decisions::rank_trial::set(&mut inner, cx, v, &mut sweeps).map(|_| ()),
            Op::PollBallotSet(a) => {
                polls::ballot_once(&mut inner, cx, a, &mut crate::waves::Reader::new(cx), Some(&mut ballots))
            }
            _ => Err(Fail::Stop(ExecError::unsupported_op(o.code()))),
        };
        if let Err(e) = result {
            cx.entry_ordinal.reset(mark);
            return Err(attempt(e, i));
        }
        applied.push((i, o.code()));
    }
    let diff = inner.into_diff();
    s.absorb(diff);
    Ok(applied)
}
