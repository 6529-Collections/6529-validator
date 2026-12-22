//! Read the exact terms an unsigned committee proposal would fund.
//! The result supplies no grant, authorization, or reusable session.
use super::super::super::{ordinary, session::terminal::series::history};
use super::*;
use crate::handlers::champion_governance::{authority::MemberCheck, authority_history};

pub(in super::super::super) fn draft_open(
    current: &State,
    cx: &Cx<'_>,
    check: &MemberCheck,
    body: wire_vote::Body,
    (plan, rate, capacity): (&Plan, Tariff, Capacity),
) -> Result<Domain, Fail> {
    let pos = cx.fee.and_then(|f| f.champion_position()).ok_or_else(refused)?;
    let parent = pos.parent_state;
    let h = cx.header;
    ensure(!current.is_witness() && !parent.is_witness() && (pos.is_member_draft() || pos.is_wallet_preview()))?;
    ensure(h.principal == plan.owner && h.rule_version == cx.params.rules.version)?;
    ensure(body.phase == wire_vote::OPEN && body.champion != h.principal)?;
    ensure(body.asset == plan.asset && plan.asset == cx.params.currency_asset)?;
    ensure(body.exclude_shared && body.exclude_champions && body.plan == plan.commitment())?;
    ensure(plan.session_start == crossing(cx, body.closes)? && plan.cutoff == crossing(cx, body.deadline)?)?;
    let (d, terms) = proposal_terms(parent, cx, &body, plan, capacity)?;
    issuance::live::draft_group(current, cx, &d, &terms)?;
    let (receipt, row) = inspect((parent, current, current), cx, body, (&d, plan, rate, &terms), |domain, b| {
        let committee = check.committee();
        ensure(committee.network == domain.network && committee.champion == domain.binding.champion)?;
        ensure(committee.term == b.term && committee.revision == b.revision)?;
        ensure(committee.source == b.committee_source && committee.roster_root == b.roster_root)?;
        ensure(committee.at.height == b.authority_height && committee.at.transaction == b.authority_item)?;
        ensure(committee.at.height < cx.block.height && committee.at.ordinal == 0)?;
        let (live, assignment) = history::current(current, cx, domain, committee)?;
        ensure(live.id == b.session && assignment == b.assignment && live.ordinal == b.session_ordinal)?;
        ensure(live.starts == b.session_start && live.ends == b.session_end)?;
        ensure(live.starts <= b.issued_at && b.issued_at <= b.opens && b.opens < live.ends)?;
        Ok(live)
    })?;
    ensure(receipt != ZERO32 && receipt == terms.commitment(&d, plan, rate)?)?;
    issuance::registry::check_draft(current, cx, capacity)?;
    super::super::ordinary_limits::check_terms(
        current,
        cx,
        (&d, plan, rate),
        (&terms, receipt, slot(cx, cx.block.time_ms)?, h.principal),
    )?;
    cx.meter.add(capacity.opening_ru)?;
    let pairs = row.verify(&d)?.pairs();
    authority_history::preflight_admit(
        current,
        &d.network,
        &d.binding.champion,
        &digest(&d)?,
        &pairs,
        cx.block.time_ms,
    )?;
    ensure(ordinary::direct(plan))?;
    Ok(d)
}
