//! Transaction-local fee accounting after approval. The verified owner
//! is the only payer. Network fees move in the enclosing FeeStep, never
//! in this ledger and never through a quote or an arbitrary relay.
use super::super::authority::{ApprovalClaims, VerifiedApproval};
use super::*;
use crate::{handlers::champion_lifecycle::service, money};
use chain_state::{keys::HolderKind, state::StateView};
use fees::aggregate::Before;

pub(crate) struct CheckedFee {
    approval: VerifiedApproval,
    reserve: u128,
    time_ms: u64,
    funded: u128,
    before: Before,
    transfer: Option<(payment::Valid, service::Pair)>,
}

impl CheckedFee {
    pub(crate) fn approval(&self) -> &VerifiedApproval {
        &self.approval
    }
    pub(crate) fn reserve(&self) -> u128 {
        self.reserve
    }
    pub(super) fn opens_day(&self) -> bool {
        // Before::load requires a positive fee for every present pair.
        // A zero amount alone is valid even after a fee has been paid.
        self.before.totals() == (0, 0)
    }
}

impl std::fmt::Debug for CheckedFee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedFee").field("op", &self.approval.claims().op).finish_non_exhaustive()
    }
}

pub(super) fn receipt(source: &B32) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(4).b32(source).build()
}

// Parsing a stored terminal event must distinguish a normal duplicate
// from inconsistent state. Relay and position belong to the original
// inclusion. A retry may have a different relay and a later position.
fn valid_terminal(payload: &[u8], c: &ApprovalClaims) -> Result<bool, u16> {
    let mut r = chain_tx::schema::Reader::new(payload);
    let status = r.u8()?;
    let op = r.u16()?;
    let tx = r.b32()?;
    let id = r.b32()?;
    let stored = Point { height: r.u64()?, transaction: r.u32()?, ordinal: r.u32()? };
    let principal = r.u128()?;
    let actual = r.u128()?;
    let expected = match (status, op, c.payment) {
        (1 | 2, wire::RESHARE, None) => 0,
        (1, lifecycle::ACT, Some(p)) if p.amount > 0 => p.amount,
        (2, lifecycle::ACT, Some(_)) => 0,
        _ => return Ok(false),
    };
    Ok(r.remaining() == 0
        && op == c.op
        && tx != ZERO32
        && id == c.champion
        && stored.height > 0
        && stored.ordinal == 0
        && stored <= c.at
        && principal == expected
        && actual > 0
        && actual <= c.max_fee)
}

fn available(s: &dyn StateWrite, c: &ApprovalClaims) -> Result<(), Fail> {
    let Some(value) = read(s, &receipt(&c.source))? else { return Ok(()) };
    if valid_terminal(&value, c) != Ok(true) {
        return Err(invariant());
    }
    Err(Fail::field(codes::ALREADY_EXISTS, 0))
}

fn final_bytes(c: &ApprovalClaims, applied: bool, principal: u128, fee: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(115);
    out.push(if applied { 1 } else { 2 });
    out.extend(c.op.to_be_bytes());
    out.extend(c.tx_id);
    out.extend(c.champion);
    out.extend(c.at.height.to_be_bytes());
    out.extend(c.at.transaction.to_be_bytes());
    out.extend(c.at.ordinal.to_be_bytes());
    out.extend(principal.to_be_bytes());
    out.extend(fee.to_be_bytes());
    out
}

fn check_frame(d: &VerifiedApproval, cx: &Cx<'_>) -> Result<(), Fail> {
    let c = d.claims();
    let (p, source) = flex_position(cx)?;
    let t = flex_terms(p, &source)?;
    let committee = d.committee();
    require(
        d.matches(cx)
            && c.source == source
            && c.op == p.op
            && c.network == p.network
            && c.tx_id == p.tx_id
            && c.at.transaction == p.transaction
            && c.at.ordinal == 0
            && c.at.height == p.height
            && c.asset == t.asset
            && c.max_bytes == t.max_bytes
            && c.max_work == t.max_work
            && c.max_fee == t.max_fee
            && c.tip_per_ru == 0
            && c.expires_at == t.expires_at
            && c.champion == committee.champion
            && c.network == committee.network
            && c.term == committee.term
            && c.revision == committee.revision,
        codes::FIELD_RULE,
    )
}

fn environment<'a>(cx: &'a Cx<'_>) -> Env<'a> {
    Env { block: *cx.block, params: cx.params, tdh: cx.tdh, entry_ordinal: cx.entry_ordinal }
}

fn unspent(s: &dyn StateWrite, r: &Request) -> Result<(), Fail> {
    for key in
        [schedule::slot(r), schedule::history(&r.digest), schedule::pending(&r.digest), schedule::done(&r.digest)]
    {
        require(read(s, &key)?.is_none(), 0x3118)?;
    }
    Ok(())
}

/// Preview a single direct payment against the exact unsigned position. This
/// cannot produce a CheckedFee, an approval, a settlement or a new receipt.
pub(crate) fn economic(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    check: &authority::MemberCheck,
    reserve: u128,
) -> Result<(), Fail> {
    use super::super::p61_flex;

    let (position, source) = flex_position(cx)?;
    require(
        position.is_member_draft()
            && position.op == lifecycle::ACT
            && position.op_version() == 3
            && position.transaction == 0
            && position.ordinal == 0
            && check.role() == 3
            && check.candidate() == position.tx_id
            && check.parent_root() == position.parent_root,
        codes::NOT_RELEASED,
    )?;
    let step = cx.fee.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    require(reserve == crate::fees::personal_reserve(step, cx.header)?, codes::FEE_UNCOVERED)?;
    personal::gate(cx)?;
    let (a, key, ballot) = preflight_act(s, cx)?;
    personal::check_action(s, cx, &a)?;
    let terms = flex_terms(position, &source)?;
    require(
        ballot.is_none()
            && check.action() == Some(&a)
            && check.committee() == &key
            && terms.matches(cx.header, position.wire_size())
            && p61_flex::action_digest(cx.params.rules.version, &a, None, &terms) == Ok(check.digest()),
        codes::NOT_RELEASED,
    )?;
    let r = &a.request;
    let (subject, version, proofs) = flex_rows(position, &source)?;
    require(subject == r.champion && version == r.version && proofs.len() == 1, codes::FIELD_RULE)?;
    let pairs = verdicts::check(s, cx, &a, verdicts::Evidence::Verdicts(&proofs))?;
    require(pairs.len() == 1, codes::FIELD_RULE)?;
    require(read(s, &receipt(&source))?.is_none(), codes::ALREADY_EXISTS)?;
    let funded = money::balance(s, HolderKind::Principal, &subject, &a.asset)?;
    require(funded == step.terms().ok_or_else(invariant)?.payer_balance(), codes::FIELD_RULE)?;
    require(funded >= reserve, codes::INSUFFICIENT_BALANCE)?;
    let before = Before::load(s, &subject, position.time_ms, &a.asset)?;
    committee::term_at(s, r, &key)?;
    payment::choices(&a, None)?;
    unspent(s, r)?;
    let (spent, fees) = before.totals();
    payment::direct(s, cx, &environment(cx), &a, spent, fees, reserve)?;
    Ok(())
}

pub(crate) fn verify_network_fee(
    s: &dyn StateView,
    d: VerifiedApproval,
    cx: &Cx<'_>,
    reserve: u128,
) -> Result<CheckedFee, Fail> {
    let s = &Overlay::new(s);
    check_frame(&d, cx)?;
    let c = d.claims();
    let evidence = match (c.op, d.action()) {
        (wire::RESHARE, None) => {
            let expected = preflight_key(s, cx)?;
            require(&expected == d.committee(), codes::FIELD_RULE)?;
            None
        }
        (lifecycle::ACT, Some(a)) => {
            let (expected, key, ballot) = preflight_act(s, cx)?;
            require(&expected == a && d.committee() == &key && ballot.is_none(), codes::FIELD_RULE)?;
            let (p, source) = flex_position(cx)?;
            let (subject, version, proofs) = flex_rows(p, &source)?;
            require(subject == c.champion && version == a.request.version && proofs.len() == 1, codes::FIELD_RULE)?;
            let pairs = verdicts::check(s, cx, a, verdicts::Evidence::Verdicts(&proofs))?;
            let [pair] = pairs.as_slice() else { return Err(invariant()) };
            Some(*pair)
        }
        _ => return Err(Fail::field(codes::FIELD_RULE, 0)),
    };
    reserve_verified(s, d, cx, reserve, evidence)
}

fn reserve_verified(
    s: &dyn StateWrite,
    d: VerifiedApproval,
    cx: &Cx<'_>,
    reserve: u128,
    evidence: Option<service::Pair>,
) -> Result<CheckedFee, Fail> {
    let c = d.claims();
    let id = &c.champion;
    let time_ms = cx.block.time_ms;
    available(s, c)?;
    require(reserve != 0 && reserve <= c.max_fee, codes::LIMIT)?;
    let funded = money::balance(s, HolderKind::Principal, id, &c.asset)?;
    require(funded >= reserve, codes::INSUFFICIENT_BALANCE)?;
    let before = Before::load(s, id, time_ms, &c.asset)?;
    let transfer = match (c.op, d.action(), c.payment, evidence) {
        (wire::RESHARE, None, None, None) => {
            let t = d.committee();
            require(t.at == c.at && t.source == c.source, codes::FIELD_RULE)?;
            committee::new_term(s, t)?;
            fees::outflow(s, id, time_ms, reserve, 0)?;
            None
        }
        (lifecycle::ACT, Some(a), Some(payment), Some(pair)) => {
            let r = &a.request;
            require(
                r.at == c.at && r.source == c.source && r.champion == *id && a.payments.as_slice() == [payment],
                codes::FIELD_RULE,
            )?;
            committee::term_at(s, r, d.committee())?;
            payment::choices(a, None)?;
            unspent(s, r)?;
            let (spent, fees) = before.totals();
            let valid = payment::direct(s, cx, &environment(cx), a, spent, fees, reserve)?;
            Some((valid, pair))
        }
        _ => return Err(Fail::field(codes::FIELD_RULE, 0)),
    };
    Ok(CheckedFee { approval: d, reserve, time_ms, funded, before, transfer })
}

fn charged_balance(s: &dyn StateWrite, checked: &CheckedFee, charged: u128) -> Result<(), Fail> {
    let c = checked.approval.claims();
    let n = money::balance(s, HolderKind::Principal, &c.champion, &c.asset)?;
    if charged == 0 || charged > checked.reserve || n.checked_add(charged) != Some(checked.funded) {
        return Err(invariant());
    }
    Ok(())
}

pub(crate) fn execute_approved(s: &mut dyn StateWrite, cx: &Cx<'_>, checked: &CheckedFee) -> Result<(), Fail> {
    check_frame(&checked.approval, cx)?;
    apply(s, cx, checked)?;
    if checked.approval().action().is_none() {
        authority::retain_setup(s, cx, checked.approval())?;
    }
    Ok(())
}

// The transaction driver discards the entire child on any late refusal.
// Only the outer FeeStep can later commit the measured charge.
fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, checked: &CheckedFee) -> Result<(), Fail> {
    let d = checked.approval();
    let c = d.claims();
    if cx.block.time_ms != checked.time_ms || cx.block.height != c.at.height || *cx.tx_id != c.tx_id {
        return Err(invariant());
    }
    available(s, c)?;
    charged_balance(s, checked, checked.reserve)?;
    execution::live(s, cx, &c.champion)?;
    current_key(s, cx, d.committee())?;
    match (d.action(), &checked.transfer) {
        (None, None) => committee::put_term(s, d.committee()),
        (Some(a), Some((valid, pair))) => {
            let r = &a.request;
            let [p] = a.payments.as_slice() else { return Err(invariant()) };
            unspent(s, r)?;
            let env = environment(cx);
            service::recheck(s, &env, &c.champion, &payment::body(r, p), pair)?;
            payment::transfer(s, &env, a, &r.digest, p, valid, false)?;
            write(s, &schedule::slot(r), &r.digest)?;
            write(s, &schedule::history(&r.digest), &r.source)?;
            write(s, &schedule::done(&r.digest), &r.digest)
        }
        _ => Err(invariant()),
    }
}

fn confirm(s: &dyn StateWrite, d: &VerifiedApproval, applied: bool) -> Result<u128, Fail> {
    if let Some(a) = d.action() {
        let r = &a.request;
        if read_word(s, &schedule::slot(r))? != applied.then_some(r.digest)
            || read_word(s, &schedule::history(&r.digest))? != applied.then_some(r.source)
            || read_word(s, &schedule::done(&r.digest))? != applied.then_some(r.digest)
        {
            return Err(invariant());
        }
        let [p] = a.payments.as_slice() else { return Err(invariant()) };
        Ok(if applied { p.amount } else { 0 })
    } else {
        let key = d.committee();
        if previous(s, &key.champion, key.revision)? != applied.then(|| (*key, Vec::new())) {
            return Err(invariant());
        }
        Ok(0)
    }
}

pub(crate) fn record_network_fee(
    s: &mut dyn StateWrite,
    checked: &CheckedFee,
    env: &Env<'_>,
    actual: u128,
    applied: bool,
) -> Result<(), Fail> {
    let d = checked.approval();
    let c = d.claims();
    if env.block.height != c.at.height
        || env.block.time_ms != checked.time_ms
        || env.params.network_id != c.network
        || env.params.currency_asset != c.asset
        || read(s, &receipt(&c.source))?.is_some()
    {
        return Err(invariant());
    }
    charged_balance(s, checked, actual)?;
    let amount = confirm(s, d, applied)?;
    // Every post-reservation discrepancy aborts the enclosing transaction.
    // A ledger failure is never a second, chargeable operation failure.
    atomic(s, |s| {
        checked.before.commit(s, &c.champion, checked.time_ms, &c.asset, amount, actual)?;
        write(s, &receipt(&c.source), &final_bytes(c, applied, amount, actual))
    })
    .map_err(|e| match e {
        Fail::Rule(_) => invariant(),
        other => other,
    })
}

// A synthetic control exercises the same budget, reservation, effects and
// final settlement without manufacturing a live executor position.
#[cfg(test)]
pub(crate) fn verify_network_fee_fixture(
    s: &dyn StateView,
    d: VerifiedApproval,
    cx: &Cx<'_>,
    reserve: u128,
) -> Result<CheckedFee, Fail> {
    let s = &Overlay::new(s);
    let c = d.claims();
    if cx.fee.and_then(|fee| fee.champion_position()).is_some()
        || d.matches(cx)
        || c.tx_id != *cx.tx_id
        || c.tx_id == ZERO32
        || c.at.ordinal != 0
        || c.at.height != cx.block.height
        || c.source == ZERO32
        || c.network != cx.params.network_id
        || c.asset != cx.params.currency_asset
        || c.max_fee != cx.header.max_fee
        || c.max_work != cx.header.max_work
        || c.expires_at != cx.header.expires_at
        || c.expires_at <= cx.block.time_ms
        || c.champion != d.committee().champion
        || c.tip_per_ru != 0
    {
        return Err(Fail::field(codes::FIELD_RULE, 0));
    }
    execution::live(s, cx, &c.champion)?;
    current_key(s, cx, d.committee())?;
    let evidence = if let Some(a) = d.action() {
        let pairs = verdicts::check(s, cx, a, verdicts::Evidence::Fixture)?;
        let [pair] = pairs.as_slice() else { return Err(invariant()) };
        Some(*pair)
    } else {
        None
    };
    reserve_verified(s, d, cx, reserve, evidence)
}

#[cfg(test)]
pub(crate) fn execute_fixture(s: &mut dyn StateWrite, cx: &Cx<'_>, checked: &CheckedFee) -> Result<(), Fail> {
    if cx.fee.and_then(|fee| fee.champion_position()).is_some() || checked.approval().matches(cx) {
        return Err(invariant());
    }
    apply(s, cx, checked)
}
