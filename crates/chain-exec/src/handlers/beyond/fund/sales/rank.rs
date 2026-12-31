//! The existing Unit lock points to the first lien. Additional liens have
//! separate terms, lenders, clocks and balances. No signature can silently
//! attach a junior after the borrower specified another predecessor.
use super::*;

pub fn register_rank(
    s: &mut dyn StateWrite,
    cx: &Cx,
    u: &mut Unit,
    cl: &NftClass,
    id: &B32,
    senior: &B32,
) -> Result<u64, Fail> {
    let occupied = u.flags & 8 != 0;
    need(occupied == (*senior != ZERO32), 0x1001, 15)?;
    if !occupied {
        u.lock_ref = *id;
        u.flags |= 8;
        return Ok(1);
    }
    let (key, mut a) = stack(s, u)?;
    need(a.ranks.last() == Some(senior) && a.auction == ZERO32, 0x1001, 15)?;
    need(a.ranks.len() < 4, 0x3897, 15)?;
    for t in [&cl.resale, &cl.next_resale] {
        let bps = u32::from(t.rate_bps) + if t.base > 1 { u32::from(t.price_rate_bps) } else { 0 };
        need(t.base == 0 || t.max_per_sale != 0 || bps < 10_000, 0x3897, 15)?;
    }
    for prior in &a.ranks {
        let h = load::<LoanHold>(s, &k(HOLD, prior), 15)?;
        need(h.reference[31] == 0, 0x3897, 15)?;
        let l = load::<Loan>(s, &k(LOAN, prior), 15)?;
        let due = l.call_end.saturating_add(held_ms(s, prior)?);
        need(l.status != 3 || cx.block.time_ms < due, 0x389a, 15)?;
    }
    a.ranks.push(*id);
    save_stack(s, &key, &a, u)?;
    Ok(a.ranks.len() as u64)
}

pub fn lien_live(s: &dyn StateView, u: &Unit, id: &B32) -> Result<bool, Fail> {
    Ok(u.flags & 8 != 0 && stack(s, u)?.1.ranks.contains(id))
}

pub fn senior_cap(s: &dyn StateView, u: &Unit, id: &B32, refinancing: bool) -> Result<u128, Fail> {
    let (_, a) = stack(s, u)?;
    need(!refinancing || a.auction == ZERO32, 0x389a, 1)?;
    let mut cap = 0;
    for prior in a.ranks {
        if prior == *id {
            return Ok(cap);
        }
        cap = plus(cap, load::<Loan>(s, &k(LOAN, &prior), 1)?.cap)?;
    }
    Err(Fail::field(0x1001, 1))
}

/// The old body does not sign a price to buy out other ranks.
pub fn sole(s: &dyn StateView, u: &Unit, id: &B32) -> Result<bool, Fail> {
    Ok(stack(s, u)?.1.ranks.as_slice() == [*id])
}

/// Test senior payment against the signed ceiling and the borrower's
/// remaining rights before committing the take in the transaction overlay.
/// Return the sum of the seniors' principals for pricing the resale.
pub fn buy_out(
    s: &mut dyn StateWrite,
    cx: &Cx,
    u: &mut Unit,
    id: &B32,
    asset: &B32,
    max_pay: u128,
) -> Result<u128, Fail> {
    prepare_take(s, cx, u, id)?;
    let (key, mut a) = stack(s, u)?;
    let rank = a.ranks.iter().position(|p| p == id).ok_or(Fail::field(0x1001, 1))?;
    let mut payments = Vec::new();
    let (mut debt, mut capital) = (0, 0);
    for (i, prior) in a.ranks.iter().enumerate() {
        if i == rank {
            continue;
        }
        let l = load::<Loan>(s, &k(LOAN, prior), 1)?;
        need(l.asset == *asset, 0x3491, 1)?;
        if l.status != 1 {
            if i < rank {
                let h = load::<LoanHold>(s, &k(HOLD, prior), 1)?;
                payments.push((heir(s, &h.party)?, l.repay));
                debt = plus(debt, l.repay)?;
                capital = plus(capital, l.principal)?;
            } else {
                cut_event(u, cx, prior, i, 0);
            }
        }
    }
    let payer = &cx.header.principal;
    need(money::balance(s, HolderKind::Principal, payer, asset)? >= debt, 0x1007, 3)?;
    need(debt <= max_pay, 0x34a1, 3)?;
    if debt != 0 {
        money::debit(s, HolderKind::Principal, payer, asset, debt)?;
        for (p, n) in payments {
            money::credit(s, HolderKind::Principal, &p, asset, n)?;
        }
    }
    for prior in a.ranks.drain(..) {
        if prior != *id {
            erase(s, &prior)?;
        }
    }
    save_stack(s, &key, &a, u)?;
    Ok(capital)
}
