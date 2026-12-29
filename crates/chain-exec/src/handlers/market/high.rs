//! Pooled NEW_HIGH settlement. The seller gives up the
//! highest lots first. A resale takes priority over a primary in that set.
use super::*;
use crate::{
    handlers::nft::lots,
    typed::{Holding, Lot},
};
use chain_state::records::AccessError;

const BAD: ExecError = ExecError::Invariant("invalid pooled market lots");

pub(super) fn active(params: &Params, c: &NftClass, now: u64) -> bool {
    lots::active(c, now) && chain_tx::actions::active(&params.rules)
}

pub(super) fn seller(s: &dyn StateView, o: &Order) -> Result<Holding, ExecError> {
    typed::get(s, &keys::holding(&o.work_id, o.class_index, &o.maker))
}

pub(super) fn check(s: &dyn StateView, o: &Order, q: u64, price: u128, min: u128, field: u32) -> Result<(), Fail> {
    let given = lots::take(&mut seller(s, o)?, q, true)?;
    if !lots::enough(&given, price, min)? {
        return Err(Fail::field(codes::FILL_LIMIT, field));
    }
    Ok(())
}

// A fill can clear against a different maker and at a different price.
// Carry a positive guard to that step without changing the v1 Fill record.
pub(super) fn remember(s: &mut dyn StateWrite, p: &Params, tx: &B32, min: u128) -> Result<(), ExecError> {
    let mut v = Family::FillMinimum.header(p).to_vec();
    v.extend(min.to_be_bytes());
    Ok(s.set(&Family::FillMinimum.key(p, tx), v).map_err(AccessError::State)?)
}

pub(super) fn forget(s: &mut dyn StateWrite, p: &Params, tx: &B32) -> Result<Option<u128>, ExecError> {
    let k = Family::FillMinimum.key(p, tx);
    let Some(v) = s.get(&k).map_err(AccessError::State)? else { return Ok(None) };
    if v.len() != 20 || v[..4] != Family::FillMinimum.header(p) {
        return Err(BAD);
    }
    s.delete(&k).map_err(AccessError::State)?;
    Ok(Some(u128::from_be_bytes(v[4..].try_into().map_err(|_| BAD)?)))
}

// Called before any pair of this bid settles. The state already includes
// earlier bids. A maker can have several asks in the same allocation.
pub(super) fn accepts(
    s: &dyn StateView,
    asks: &[Ask],
    allocation: &[(usize, usize, u64)],
    price: u128,
    min: u128,
) -> Result<bool, ExecError> {
    if price >= min {
        return Ok(true);
    }
    let mut sellers = BTreeMap::new();
    let mut incoming = Vec::new();
    for &(_, k, q) in allocation {
        let o = &asks[k].order;
        let h = match sellers.entry(o.maker) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => e.insert(seller(s, o)?),
        };
        incoming.extend(lots::take(h, q, true)?);
        h.quantity = h.quantity.checked_sub(q).ok_or(BAD)?;
    }
    lots::enough(&incoming, price, min)
}

// English and sealed auctions remove the offered lots from circulation
// until sale or return. Keep the original lot order and quantities.
pub(super) fn reserve(s: &mut dyn StateWrite, p: &Params, id: &B32, h: &mut Holding, q: u64) -> Result<(), ExecError> {
    let mut v = Family::AuctionLots.header(p).to_vec();
    for l in lots::take(h, q, true)? {
        v.extend(l.quantity.to_be_bytes());
        v.extend(l.high.to_be_bytes());
    }
    Ok(s.set(&Family::AuctionLots.key(p, id), v).map_err(AccessError::State)?)
}

pub(super) fn reserved(s: &dyn StateView, p: &Params, id: &B32, q: u64) -> Result<Option<Vec<Lot>>, ExecError> {
    let Some(v) = s.get(&Family::AuctionLots.key(p, id)).map_err(AccessError::State)? else { return Ok(None) };
    if v.len() < 28 || v.len() > 4 + 24 * lots::MAX_LOTS || v[..4] != Family::AuctionLots.header(p) {
        return Err(BAD);
    }
    let mut group = Vec::new();
    for l in v[4..].chunks(24) {
        let (n, high) = l.split_at_checked(8).ok_or(BAD)?;
        group.push(Lot {
            quantity: u64::from_be_bytes(n.try_into().map_err(|_| BAD)?),
            high: u128::from_be_bytes(high.try_into().map_err(|_| BAD)?),
        });
    }
    if lots::total(&group)? != q || group.windows(2).any(|p| p[0].high <= p[1].high) {
        return Err(BAD);
    }
    Ok(Some(group))
}

pub(super) fn release(s: &mut dyn StateWrite, p: &Params, id: &B32, q: u64) -> Result<Option<Vec<Lot>>, ExecError> {
    let group = reserved(&*s, p, id, q)?;
    if group.is_some() {
        s.delete(&Family::AuctionLots.key(p, id)).map_err(AccessError::State)?;
    }
    Ok(group)
}

pub(super) fn royalty(c: &NftClass, now: u64, resale: &[Lot], price: u128) -> Result<u128, ExecError> {
    let t = if c.next_resale_ms != 0 && now >= c.next_resale_ms { &c.next_resale } else { &c.resale };
    let q = u128::from(lots::total(resale)?);
    let v = if c.gift_rule == no::gift::NONE { price.max(c.sale_floor) } else { price };
    let mut amount = 0;
    if t.term_end_ms == 0 || now < t.term_end_ms {
        let extra = chain_econ::arith::mul_div(v, q * u128::from(t.price_rate_bps), 10_000).unwrap_or(u128::MAX);
        amount = lots::gain(resale, v, t.rate_bps)?.saturating_add(extra).max(q.saturating_mul(t.min_per_sale));
        if t.max_per_sale != 0 {
            amount = amount.min(q.saturating_mul(t.max_per_sale));
        }
    }
    if c.gift_rule == no::gift::FALLBACK {
        amount = amount.max(q.saturating_mul(c.gift_fee));
    }
    Ok(amount)
}

pub(super) fn transfer(
    buyer: &mut Holding,
    mut primary: Vec<Lot>,
    resale_count: u64,
    kept: bool,
    price: u128,
) -> Result<Vec<Lot>, ExecError> {
    let n = lots::total(&primary)?;
    let resale = lots::split(&mut primary, resale_count, true)?;
    if !kept {
        for l in &mut primary {
            l.high = l.high.max(price);
        }
    }
    primary.extend(resale.iter().map(|l| Lot { quantity: l.quantity, high: l.high.max(price) }));
    lots::acquire(buyer, primary, n, price)?;
    Ok(resale)
}
