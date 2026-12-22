//! Ordinary settlement only. Fee coverage, ordering, amount charged,
//! refunds of the gas reserve and tips are handled by the executor.
use super::*;

pub(in super::super) fn direct(p: &Plan) -> bool {
    (p.per_slot, p.proof_slots, p.signing_slots) == (0, 0, 0)
}

pub(in super::super) fn liquid(s: &dyn StateWrite, cx: &Cx<'_>, p: &Plan, r: Tariff, amount: u128) -> Result<(), Fail> {
    // At this point the opening transaction's reserve has already left
    // the balance. Future prices or intervening spending are not promised.
    let free = money::balance(s, HolderKind::Principal, &p.owner, &p.asset)?;
    let first = price::first_fee(cx, p, r)?;
    require(
        amount != 0
            && amount == price::terms(p)?
            && first != 0
            && free.checked_sub(amount).is_some_and(|left| left >= first),
        codes::FEE_UNCOVERED,
    )
}

pub(in super::super) fn release(cx: &Cx<'_>, p: &Plan, page: &Portion, rate: Tariff, used: u64) -> Result<u128, Fail> {
    let base = check_fee(cx)?;
    let step = cx.fee.ok_or_else(invariant)?;
    let fee = step.terms().ok_or_else(invariant)?;
    let h = cx.header;
    // Never read, credit or convert balances after currency retirement.
    require(p.asset == cx.params.currency_asset, codes::FIELD_RULE)?;
    let own = h.principal == p.owner
        && fee.payer() == fees::Payer::Principal
        && h.fee_mode == 3
        && h.sponsor_ref == ZERO32
        && step.sponsor().is_none()
        && step.wallet().is_none();
    paid(own, used, base, rate, page.ceiling, fee.reserve())
}

fn paid(own: bool, used: u64, base: u128, rate: Tariff, ceiling: u128, reserve: u128) -> Result<u128, Fail> {
    let quoted = rate.cost(used)?;
    if quoted == 0 || quoted > ceiling {
        return Err(invariant());
    }
    if !own {
        return Ok(0);
    }
    let actual = base.checked_mul(u128::from(used)).ok_or_else(invariant)?;
    require(actual <= reserve, codes::FEE_UNCOVERED)?;
    // Never release a tip, unmeasured work or a speculative price rise.
    Ok(quoted.min(actual))
}
