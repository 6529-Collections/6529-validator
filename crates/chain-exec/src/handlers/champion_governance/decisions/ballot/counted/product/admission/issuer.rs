//! Authenticate one voted payment before enrolling it for a count.
//! A registered charter selects the group and terms. The authorized
//! committee selects the payments and their order. Neither a voter nor
//! the account paying for a page supplies either decision.
use super::super::session::{Limits, Session};
use super::*;
use crate::{
    handlers::{
        champion_governance::{self as governance, decisions},
        champion_lifecycle::{amendments, service, vote_terms::Terms, Life},
    },
    typed::{Champion, Group, GroupDef},
};
use chain_state::{State, StateView};
use chain_tx::{
    champion_lifecycle::{voted as wire_vote, Act},
    envelope::Admitted,
    hash::keccak256_parts,
    wave_ops::group,
};

mod proposal;
mod storage;
pub(in super::super) use proposal::draft_open;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(in super::super::super) use tests::{install_example, retained_ballot};

fn refused() -> Fail {
    Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0)
}

fn ensure(condition: bool) -> Result<(), Fail> {
    if condition {
        Ok(())
    } else {
        Err(refused())
    }
}

// A cast or count can inspect these facts but cannot issue a new opening.
pub(in super::super::super) struct Parties {
    row: storage::Row,
    affected: Vec<B32>,
    roles: Vec<B32>,
    evidence: B32,
}

impl Parties {
    pub(in super::super::super) fn affected(&self) -> &[B32] {
        &self.affected
    }
    pub(in super::super::super) fn roles(&self) -> &[B32] {
        &self.roles
    }
    pub(in super::super::super) fn evidence(&self) -> B32 {
        self.evidence
    }
    // Only service principals have active duties. The Champion and
    // recipient remain separately excluded for vote eligibility.
    pub(in super::super) fn pairs(&self) -> Vec<(B32, B32)> {
        let mut pairs: Vec<_> = self.row.acts.iter().map(|act| (act.runner, act.auditor)).collect();
        pairs.sort_unstable();
        pairs.dedup();
        pairs
    }
}

pub(in super::super) struct Original {
    pub act: Act,
    pub terms: Terms,
    pub founder: B32,
    pub protected: u32,
    pub charter: B32,
    pub original: Session,
    pub limits: Limits,
    pub deadline: u64,
    pub envelope_expires: u64,
    pub source: B32,
    pub asset: B32,
    pub assignment: B32,
}

pub(in super::super::super) fn parties(s: &dyn StateView, d: &Domain) -> Result<Parties, Fail> {
    storage::read(s, d)
}

pub(in super::super) fn original(s: &dyn StateView, d: &Domain, winner: &B32) -> Result<Original, Fail> {
    let row = parties(s, d)?.row;
    let act = row
        .acts
        .into_iter()
        .find(|act| act.digest(&d.network, &row.asset, &d.binding.champion, d.binding.version) == *winner)
        .ok_or_else(refused)?;
    Ok(Original {
        act,
        terms: row.terms,
        founder: row.founder,
        protected: row.protected,
        charter: row.charter,
        original: row.original,
        limits: row.limits,
        deadline: row.deadline,
        envelope_expires: d.binding.expires,
        source: d.binding.source,
        asset: row.asset,
        assignment: row.assignment,
    })
}

// The caller applies this to the same private overlay as enroll and the
// reservation index. Returning an error discards the entire overlay.
pub(in super::super) fn record(s: &mut dyn StateWrite, d: &Domain, grant: &Parties) -> Result<(), Fail> {
    storage::store(s, d, grant)
}

fn registered(
    parent: &State,
    before: &State,
    current: &State,
    d: &Domain,
    terms: Terms,
    asset: &B32,
) -> Result<(u32, B32, Life), Fail> {
    let id = &d.binding.champion;
    let prior = amendments::payment_terms(parent, id)?;
    ensure(prior == amendments::payment_terms(before, id)? && prior == amendments::payment_terms(current, id)?)?;
    let (protected, founder, life) = &prior;
    let rules = &life.rules;
    ensure(*protected == 1 && *founder != *id && *founder != ZERO32 && !life.resigned && !life.dissolved)?;
    ensure(
        life.version == d.binding.version && rules.kind == 1 && rules.valid() && life.charter == rules.commitment(),
    )?;
    ensure(rules.recipient != *id && life.constitution == rules.constitution)?;
    ensure(
        rules.document == terms.document(&d.network, founder, asset, &rules.recipient, rules.per_act, rules.per_day)?,
    )?;
    Ok(prior)
}

fn require_group(s: &State, terms: Terms, at: u64, height: u64) -> Result<(), Fail> {
    let g = typed::get::<Group, _>(s, &keys::group(&terms.group))?;
    ensure(g.version == terms.version && g.active_from <= at)?;
    let def = typed::get::<GroupDef, _>(s, &keys::group_def(&terms.group, terms.version))?;
    ensure(def.activation_height <= height && matches!(def.predicate_mode, group::LIST_ONLY | group::ALL_CLAUSES))
}

// The envelope is consumed at OPEN. The committee and service authorities
// govern the later payment through the separately signed deadline.
fn opening_window(
    now: u64,
    not_before: u64,
    header_expires: u64,
    binding: &Binding,
    deadline: u64,
) -> Result<(), Fail> {
    ensure(not_before <= now && now < header_expires && now == binding.opens)?;
    ensure(binding.opens < binding.closes && binding.closes < deadline && deadline <= binding.expires)
}

fn checked_opening(item: &Admitted, cx: &Cx<'_>, p: &Plan) -> Result<wire_vote::Body, Fail> {
    let h = cx.header;
    let tx = &item.tx;
    ensure(item.tx_id == *cx.tx_id && tx.header == *h && tx.network_id == cx.params.network_id)?;
    ensure(tx.op_type == lifecycle::ACT && tx.op_version == wire_vote::VERSION && item.op.code() == lifecycle::ACT)?;
    ensure(h.principal == p.owner && h.rule_version == cx.params.rules.version && p.asset == cx.params.currency_asset)?;
    wire_vote::check(&tx.body, h, &cx.params.rules).map_err(Fail::Rule)?;
    let body = wire_vote::parse(&tx.body).map_err(Fail::Rule)?;
    ensure(body.phase == wire_vote::OPEN && item.size <= body.max_bytes as usize)?;
    ensure(body.champion != h.principal && body.asset == p.asset && body.exclude_shared && body.exclude_champions)?;
    ensure(body.plan == p.commitment() && p.session_start == crossing(cx, body.closes)?)?;
    ensure(p.cutoff == crossing(cx, body.deadline)?)?;
    Ok(body)
}

// A funded count purchases work at the ordinary tariff. No protected
// throughput, execution window, or SYSTEM allocation accompanies it.
// Capacity.per_slot is solely a conservative bound on new principal IDs.
fn fee_only(p: &Plan, c: &Capacity, signed_bound: u64, max_items: u16) -> Result<(), Fail> {
    ensure((1..u64::MAX).contains(&signed_bound) && p.bound == signed_bound)?;
    ensure(p.per_slot == 0 && p.proof_slots == 0 && p.signing_slots == 0)?;
    ensure(p.session_start.checked_add(1) == Some(p.close_slot))?;
    ensure(c.guaranteed_ru == 0 && c.other_system_ru == 0)?;
    ensure(c.crossing_extra == 0 && c.crossing_slack == 0)?;
    ensure(c.per_slot == 2 * u64::from(max_items) && max_items != 0 && c.until == p.cutoff)
}

// Protect payment coverage against principals created by preceding
// transactions and by every possible remaining writer before the cut.
fn cover_census(p: &Plan, c: &Capacity, existing: u64, at: u64) -> Result<(), Fail> {
    let upper = c.issuance(existing, at, p.close_slot).ok_or_else(refused)?;
    ensure(p.bound >= upper)
}

fn validate(body: &wire_vote::Body, cx: &Cx<'_>, d: &Domain, p: &Plan, terms: &Reservation) -> Result<(), Fail> {
    let h = cx.header;
    let max_items = cx.params.rules.section_cap(chain_tx::rules::SECTION_TXS).max_items;
    fee_only(p, &terms.capacity, body.bound, max_items)?;
    opening_window(cx.block.time_ms, h.not_before, h.expires_at, &d.binding, body.deadline)?;
    ensure(d.network == cx.params.network_id && d.kind == 1 && d.binding.op == lifecycle::ACT)?;
    ensure(body.champion == d.binding.champion && body.version == d.binding.version)?;
    ensure(body.source == d.binding.source && body.action == d.action)?;
    ensure(body.mode == d.mode && body.quorum_bps == d.quorum_bps && body.policy == d.policy)?;
    ensure(body.plan == d.plan && terms.policy.commitment() == d.policy)?;
    ensure(body.group == terms.group && body.group_version == terms.group_version)?;
    ensure(
        body.exclude_shared == terms.policy.exclude_shared && body.exclude_champions == terms.policy.exclude_champions,
    )?;
    ensure(body.opens == d.binding.opens && body.closes == d.binding.closes && body.expires == d.binding.expires)?;
    ensure(body.deadline == terms.deadline && body.closes == terms.starts && body.deadline == terms.ends)?;
    ensure(terms.before_transactions && terms.session == body.funded_session(&d.network) && terms.session != ZERO32)?;
    ensure(if body.mode == 3 { body.actions(&d.network) == d.ranked } else { d.ranked.is_empty() })
}

// Materialize a proposal, never an approval. The independently recovered
// parent charter supplies policy. The executor supplies plan and capacity.
// No choice in the request may replace a registered or metered value.
pub(in super::super) fn assemble(
    parent: &State,
    cx: &Cx<'_>,
    item: &Admitted,
    plan: &Plan,
    capacity: Capacity,
) -> Result<(Domain, Reservation), Fail> {
    ensure(!parent.is_witness())?;
    let body = checked_opening(item, cx, plan)?;
    proposal_terms(parent, cx, &body, plan, capacity)
}

fn proposal_terms(
    parent: &State,
    cx: &Cx<'_>,
    body: &wire_vote::Body,
    plan: &Plan,
    capacity: Capacity,
) -> Result<(Domain, Reservation), Fail> {
    let network = cx.params.network_id;
    let (_, _, life) = amendments::payment_terms(parent, &body.champion)?;
    let policy = ClosePolicy {
        terms: life.rules.document,
        exclude_shared: body.exclude_shared,
        exclude_champions: body.exclude_champions,
    };
    let d = Domain {
        network,
        binding: Binding {
            champion: body.champion,
            version: body.version,
            source: body.source,
            op: lifecycle::ACT,
            opens: body.opens,
            closes: body.closes,
            expires: body.expires,
        },
        action: body.action,
        policy: policy.commitment(),
        plan: body.plan,
        kind: 1,
        mode: body.mode,
        quorum_bps: body.quorum_bps,
        ranked: if body.mode == 3 { body.actions(&network) } else { Vec::new() },
    };
    let terms = Reservation {
        capacity,
        policy,
        group: body.group,
        group_version: body.group_version,
        before_transactions: true,
        session: body.funded_session(&network),
        starts: body.closes,
        ends: body.deadline,
        deadline: body.deadline,
    };
    validate(body, cx, &d, plan, &terms)?;
    Ok((d, terms))
}

fn payer(current: &State, cx: &Cx<'_>, owner: &B32) -> Result<(), Fail> {
    let crate::Signer::Wallet { address } = cx.signer else {
        return Err(refused());
    };
    let payer = typed::get::<Principal, _>(current, &keys::principal(owner))?;
    ensure(payer.status == Principal::ACTIVE && payer.kind == Principal::PERSON && !payer.is_champion())?;
    ensure(money::bound_to(current, address)? == Some(*owner))
}

fn approved_session(
    current: &State,
    before: &State,
    cx: &Cx<'_>,
    e: &crate::ordered::Evidence<'_>,
    d: &Domain,
    body: &wire_vote::Body,
) -> Result<Session, Fail> {
    let committee = decisions::approved_voted(before, cx, body)?;
    ensure(committee.network == d.network && committee.champion == d.binding.champion)?;
    ensure(committee.term == body.term && committee.revision == body.revision)?;
    ensure(committee.source == body.committee_source && committee.roster_root == body.roster_root)?;
    ensure(committee.at.height == body.authority_height && committee.at.transaction == body.authority_item)?;
    ensure(committee.at.height < cx.block.height && committee.at.ordinal == 0)?;
    let (live, assignment) = super::super::session::terminal::series::history::original(current, cx, e, d)?;
    ensure(live.id == body.session && assignment == body.assignment && live.ordinal == body.session_ordinal)?;
    ensure(live.starts == body.session_start && live.ends == body.session_end)?;
    ensure(live.starts <= body.issued_at && body.issued_at <= body.opens && body.opens < live.ends)?;
    Ok(live)
}

fn service_rows(current: &State, cx: &Cx<'_>, body: &wire_vote::Body, life: &Life) -> Result<(), Fail> {
    let id = &body.champion;
    let now = cx.block.time_ms;
    ensure(!governance::frozen(current, id, now)? && !governance::paused(current, id, 1, now)?)?;
    let live = crate::levels::inputs_now(current, cx.tdh, id)?;
    ensure(!chain_tx::champions::score_negative(live.rep, live.tdh))?;
    let using = typed::get::<Principal, _>(current, &keys::principal(id))?;
    let recipient = &life.rules.recipient;
    let target = typed::get::<Principal, _>(current, &keys::principal(recipient))?;
    ensure(using.status == Principal::ACTIVE && using.is_champion() && target.status == Principal::ACTIVE)?;
    ensure(target.kind == Principal::PERSON && !target.is_champion() && using.anchor != target.anchor)?;
    ensure(
        money::bound_to(current, &using.anchor)? == Some(*id)
            && money::bound_to(current, &target.anchor)? == Some(*recipient),
    )?;
    for proof in &body.proofs {
        let act = &proof.act;
        ensure(act.recipient == *recipient && act.amount > 0 && act.amount <= life.rules.per_act)?;
        ensure(act.kind == 1 && act.mandate == 0 && body.expires <= act.expires)?;
        ensure(act.auditor == ZERO32 && proof.auditor_key == 0 && proof.auditor_sig == [0; 64])?;
        service::review_opening(current, cx, id, body.version, act, proof, body.expires)?;
    }
    Ok(())
}

pub(in super::super) fn approve(
    current: &State,
    before: &State,
    cx: &Cx<'_>,
    e: &crate::ordered::Evidence<'_>,
    item: &Admitted,
    (d, p, rate, terms): (&Domain, &Plan, Tariff, &Reservation),
) -> Result<(B32, Parties), Fail> {
    ensure(e.parent != ZERO32 && e.parent_height.checked_add(1) == Some(cx.block.height))?;
    ensure(
        e.prior.len() == usize::from(e.item) && !e.base.is_witness() && !before.is_witness() && !current.is_witness(),
    )?;
    let body = checked_opening(item, cx, p)?;
    let (receipt, row) = inspect((e.base, before, current), cx, body, (d, p, rate, terms), |d, b| {
        approved_session(current, before, cx, e, d, b)
    })?;
    Ok((receipt, row.verify(d)?))
}

// Charter, founder, payer, service and spending checks are identical for
// a proposed opening and a signed one. Session authority is supplied only
// by the corresponding typed verifier. Inspection never writes a grant.
fn inspect(
    (parent, before, current): (&State, &State, &State),
    cx: &Cx<'_>,
    body: wire_vote::Body,
    (d, p, rate, terms): (&Domain, &Plan, Tariff, &Reservation),
    session: impl FnOnce(&Domain, &wire_vote::Body) -> Result<Session, Fail>,
) -> Result<(B32, storage::Row), Fail> {
    validate(&body, cx, d, p, terms)?;
    payer(current, cx, &p.owner)?;
    let existing = counter_end(current)?.checked_sub(1).ok_or_else(invariant)?;
    cover_census(p, &terms.capacity, existing, slot(cx, body.opens)?)?;
    let policy = Terms::registered(
        terms.group,
        terms.group_version,
        d.mode,
        Some(d.binding.closes.checked_sub(d.binding.opens).ok_or_else(refused)?),
        Some(d.quorum_bps),
        terms.policy.exclude_shared,
        terms.policy.exclude_champions,
    )?;
    let (protected, founder, life) = registered(parent, before, current, d, policy, &body.asset)?;
    ensure(terms.policy.terms == life.rules.document)?;
    require_group(parent, policy, body.opens, cx.block.height.checked_sub(1).ok_or_else(invariant)?)?;
    require_group(current, policy, body.opens, cx.block.height)?;
    let cap = typed::get::<Champion, _>(current, &keys::champion(&body.champion))?;
    ensure(cap.founder == founder && cap.paused == 0 && !cap.frozen_at(body.opens))?;
    let original = session(d, &body)?;
    service_rows(current, cx, &body, &life)?;
    let receipt = terms.commitment(d, p, rate)?;
    let limits = Limits {
        per_act: life.rules.per_act,
        per_day: life.rules.per_day,
        total_out: cap.daily_out_cap,
        max_fee: body.max_fee,
        bytes: body.max_bytes,
        work: body.max_work,
    };
    let row = storage::Row {
        vote: digest(d)?,
        receipt,
        founder,
        protected,
        charter: life.charter,
        terms: policy,
        limits,
        original,
        deadline: body.deadline,
        assignment: body.assignment,
        asset: body.asset,
        acts: body.proofs.into_iter().map(|p| p.act).collect(),
    };
    Ok((receipt, row))
}
