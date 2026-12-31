//! Opening prices an amount. No entry in this module reserves a slot,
//! transaction budget, or priority. Only the census has an issuance bound.
use super::*;

pub(super) fn terms(rules: &chain_tx::rules::Rules, p: &Plan, t: &Reservation) -> bool {
    let c = t.capacity;
    p.per_slot == 0
        && p.proof_slots == 0
        && p.signing_slots == 0
        && c.crossing_slack == 0
        && c.crossing_extra == 0
        && c.guaranteed_ru == 0
        && c.other_system_ru == 0
        && c.until == p.cutoff
        && c.opening_ru > 0
        && c.opening_limit > 0
        && p.required() == Some(c.opening_limit)
        && matches!((chain_tx::rules::joint_version(c.rules), rules.joint_version()), (19, 19 | 20) | (20, 20))
        && p.asset == rules.currency_asset
        && (chain_tx::rules::joint_version(c.rules) != 19 || p.asset == chain_tx::ids::asset_fake6529())
}

pub(super) fn authorize(
    a: &Approved,
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    d: &Domain,
    p: &Plan,
    r: Tariff,
) -> Result<Coverage, Fail> {
    let (_, at) = a.position.check(cx)?;
    let t = a.reservation;
    let upper = check_terms(s, cx, (d, p, r), (&t, a.receipt, at, a.position.principal))?;
    Ok(Coverage {
        issuance_limit: upper,
        lane_ru: 0,
        starts_ms: t.starts,
        ends_ms: t.ends,
        request_deadline_ms: t.deadline,
    })
}

pub(super) fn check_terms(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    (d, p, r): (&Domain, &Plan, Tariff),
    (t, receipt, at, principal): (&Reservation, B32, u64, B32),
) -> Result<u64, Fail> {
    let c = t.capacity;
    let rules = &cx.params.rules;
    let close = crossing(cx, d.binding.closes)?;
    let first = close.checked_add(1).ok_or_else(invariant)?;
    let ceiling = 2 * u64::from(rules.section_cap(chain_tx::rules::SECTION_TXS).max_items);
    require(
        receipt != ZERO32
            && receipt == t.commitment(d, p, r)?
            && terms(rules, p, t)
            && c.rules == rules.version
            && t.policy.commitment() == d.policy
            && t.policy.terms != ZERO32
            && t.group != ZERO32
            && t.group_version != 0
            && t.session != ZERO32
            && c.profile != ZERO32
            && c.per_slot == ceiling
            && ceiling > 0
            && c.opening_ru <= cx.header.max_work
            && p.close_slot == first
            && p.session_start == close
            && p.owner == principal
            && p.bound < u64::MAX
            && p.commitment() == d.plan
            && t.starts == d.binding.closes
            && t.starts < t.ends
            && t.ends == t.deadline
            && t.deadline <= d.binding.expires
            && p.cutoff == crossing(cx, t.deadline)?,
        codes::FIELD_RULE,
    )?;
    let read = rules.prices().read();
    require(
        r.page >= read.checked_mul(7).ok_or_else(invariant)?
            && r.lookup_limit >= read.checked_mul(7).ok_or_else(invariant)?
            && r.pair >= read.checked_mul(3).ok_or_else(invariant)?,
        codes::LIMIT,
    )?;
    r.terms(p, rules.max_tx_work)?;
    let upper = c.issuance(counter_end(s)? - 1, at, first).ok_or_else(invariant)?;
    require(p.bound >= upper, codes::LIMIT)?;
    Ok(upper)
}
