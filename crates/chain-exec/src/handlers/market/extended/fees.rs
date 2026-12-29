//! M-F and M-T. Only a newly signed recipient must still be active.
//! Stored recipients follow their heir at settlement.
use super::*;
use crate::typed::Principal;
use chain_tx::market_ops::{fee, Fee};

pub(super) fn read(s: &dyn StateView, v: &Value, field: u32) -> Result<Fee, Fail> {
    let f = v.as_struct().and_then(Fee::from_fields).ok_or(BAD)?;
    if f.recipient != ZERO32 {
        let p = typed::get::<Principal, _>(s, &keys::principal(&f.recipient))?;
        if !matches!(p.kind, Principal::PERSON | Principal::SHARED)
            || !matches!(p.status, Principal::ACTIVE | Principal::HELD)
        {
            return Err(Fail::field(0x100f, field));
        }
    }
    Ok(f)
}

pub(super) fn reserve(o: &Order, pooled: bool) -> Result<u128, ExecError> {
    let q = u128::from(o.quantity);
    let gross = o.unit_price * q;
    let f = if pooled {
        fee(&o.maker_fee, gross, o.quantity)
    } else {
        fee(&o.maker_fee, o.unit_price, 1).and_then(|x| x.checked_mul(q))
    }
    .ok_or(BAD)?;
    gross.checked_add(f.checked_mul(2).ok_or(BAD)?).ok_or(BAD)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn quote(
    s: &dyn StateView,
    cx: &Cx<'_>,
    ctx: &Settle,
    o: &Order,
    buyer: &B32,
    fs: Fee,
    fb: Fee,
    auction: Option<&B32>,
    basis_at: Option<u128>,
) -> Result<(Charges, u128, bool), Fail> {
    let (primary, basis) = if o.serial == 0 {
        let mut h = Holder::read(s, &o.work_id, o.class_index, &ctx.work, &o.maker)?;
        if h.holding.quantity < o.quantity {
            return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 1));
        }
        (h.take_marks(o.quantity), basis_at.unwrap_or(h.holding.avg_basis))
    } else {
        let u = typed::get::<Unit, _>(s, &keys::unit(&o.work_id, o.class_index, o.serial))?;
        (u64::from(u.flags & Unit::PRIMARY_PENDING != 0), u.basis)
    };
    let q = u128::from(o.quantity);
    let qp = u128::from(primary);
    let qr = q - qp;
    let price = o.unit_price;
    let total = price * q;
    let bad = || Fail::field(codes::INSUFFICIENT_BALANCE, 5);
    let buyer_fee = fee(&fb, total, o.quantity).filter(|v| *v <= market_ext::MAX - total).ok_or_else(bad)?;
    let x = price + buyer_fee / q;
    let highs = if o.serial == 0 && high::active(cx.params, &ctx.class, cx.block.time_ms) {
        use crate::handlers::nft::lots;
        let mut given = match auction {
            Some(id) => high::reserved(s, cx.params, id, o.quantity)?.ok_or(BAD)?,
            None => lots::take(&mut high::seller(s, o)?, o.quantity, true)?,
        };
        Some(lots::split(&mut given, qr as u64, true)?)
    } else {
        None
    };
    let due = |v| {
        if let Some(resale) = &highs {
            return high::royalty(&ctx.class, cx.block.time_ms, resale, v);
        }
        royalty(&ctx.class, cx.block.time_ms, qr as u64, v, basis)
    };
    let resale = due(price)?;
    if auction.is_none() && resale > price * qr && matches!(ctx.class.gift_rule, no::gift::FALLBACK | no::gift::NONE) {
        return Err(Fail::field(0x3434, 1));
    }
    let other = if primary > 0 && !creator_side(s, buyer, &ctx.work, cx.params.heirs)?.0 {
        ctx.primary.shares.iter().filter(|x| x.recipient != o.maker).map(|x| u128::from(x.bps)).sum::<u128>()
    } else {
        0
    };
    let others = |v: u128| v * qp * other / 10_000;
    let own = price * qp - others(price);
    let ordinary = price * qr - resale.min(price * qr);
    // A flat seller fee can overflow u128 before it is clamped.
    // Split its exact per-unit term from the proportional remainder.
    let rate = total * u128::from(fs.bps) / 10_000;
    let rp = chain_econ::arith::mul_div(rate, qp, q).ok_or(BAD)?;
    let part = |n: u128, r: u128, cap: u128| fs.flat.saturating_mul(n).saturating_add(r).min(cap);
    let seller_fee = part(qp, rp, own) + part(qr, rate - rp, ordinary);
    let charges = Charges {
        basis_at,
        seller_right: Some(resale.min(price * qr)),
        seller: fs.recipient,
        buyer: fb.recipient,
        fs: seller_fee,
        fb: buyer_fee,
        extra_right: due(x)?.min(x * qr).saturating_sub(resale.min(price * qr)).min((x - price) * qr),
        extra_primary: (others(x) - others(price)).min((x - price) * qp),
    };
    if total + charges.extra() > market_ext::MAX {
        return Err(bad());
    }
    Ok((charges, own + ordinary - seller_fee, primary > 0))
}

// Version 1 has no buyer fee. A non-empty fee appends its three
// canonical fields to the fixed part of the record, before any Order.
pub(super) fn store(v: &mut Vec<u8>, f: &Fee) {
    if f.recipient != ZERO32 {
        v[3] = 2;
        v.extend(f.recipient);
        v.extend(f.bps.to_be_bytes());
        v.extend(f.flat.to_be_bytes());
    }
}
pub(super) fn load(v: &[u8], off: usize) -> Result<(Fee, usize), ExecError> {
    load_version(v, off, v[3])
}
fn load_version(v: &[u8], off: usize, version: u8) -> Result<(Fee, usize), ExecError> {
    match version {
        1 => Ok((Fee::default(), off)),
        2 => {
            let p = v.get(off..off + 50).ok_or(BAD)?;
            let recipient = p[..32].try_into().map_err(|_| BAD)?;
            let bps = u16::from_be_bytes(p[32..34].try_into().map_err(|_| BAD)?);
            let flat = u128::from_be_bytes(p[34..].try_into().map_err(|_| BAD)?);
            if recipient == ZERO32 || bps > 10000 || flat > market_ext::MAX {
                return Err(BAD);
            }
            Ok((Fee { recipient, bps, flat }, off + 50))
        }
        _ => Err(BAD),
    }
}
pub(super) fn funding(price: u128, q: u64, f: &Fee) -> Option<u128> {
    let gross = price.checked_mul(q.into())?;
    let total = gross.checked_add(fee(f, gross, q)?.checked_mul(2)?)?;
    (total <= market_ext::MAX).then_some(total)
}

// Rule M-R. The floor can exceed the actual unit price. Multiply its
// rate in wide precision and saturate only an unpayable result before
// the per-sale cap. A gift minimum survives expiration and a zero base.
pub(super) fn royalty(c: &NftClass, now: u64, units: u64, price: u128, basis: u128) -> Result<u128, ExecError> {
    let t = if c.next_resale_ms != 0 && now >= c.next_resale_ms { &c.next_resale } else { &c.resale };
    let q = u128::from(units);
    let v = if c.gift_rule == no::gift::NONE { price.max(c.sale_floor) } else { price };
    let on = |value, bps: u16| chain_econ::arith::mul_div(value, q * u128::from(bps), 10_000).unwrap_or(u128::MAX);
    let mut amount = 0;
    if t.base != no::resale_base::NONE && (t.term_end_ms == 0 || now < t.term_end_ms) {
        amount = match t.base {
            no::resale_base::PRICE => on(v, t.rate_bps),
            no::resale_base::GAIN => on(v.saturating_sub(basis), t.rate_bps).saturating_add(on(v, t.price_rate_bps)),
            _ => return Err(BAD),
        };
        amount = amount.max(q.saturating_mul(t.min_per_sale));
        if t.max_per_sale != 0 {
            amount = amount.min(q.saturating_mul(t.max_per_sale));
        }
    }
    if c.gift_rule == no::gift::FALLBACK {
        amount = amount.max(q.saturating_mul(c.gift_fee));
    }
    Ok(amount)
}

#[test]
fn gift_minimum_survives_a_cap_and_expiry_and_no_gift_respects_the_floor() {
    let mut c = NftClass {
        gift_rule: no::gift::FALLBACK,
        gift_fee: 10,
        resale: Resale {
            base: no::resale_base::PRICE,
            rate_bps: 1000,
            max_per_sale: 5,
            term_end_ms: 100,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(royalty(&c, 99, 2, 1000, 0), Ok(20));
    assert_eq!(royalty(&c, 100, 2, 1000, 0), Ok(20));
    c.gift_rule = no::gift::NONE;
    c.sale_floor = 500;
    c.resale.max_per_sale = 0;
    assert_eq!(royalty(&c, 99, 2, 1, 0), Ok(100));
    assert_eq!(royalty(&c, 100, 2, 1, 0), Ok(0));
    c.sale_floor = market_ext::MAX;
    c.resale.max_per_sale = 7;
    assert_eq!(royalty(&c, 99, i64::MAX as u64, 1, 0), Ok(7 * i64::MAX as u128));
}

// Version 3/4 adds a pooled auction basis after the optional fee.
// Existing version 1/2 rows had no lotsOut reservation.
pub(super) fn store_bid(v: &mut Vec<u8>, fee: &Fee, basis_at: Option<u128>) {
    store(v, fee);
    if let Some(basis) = basis_at {
        v[3] += 2;
        v.extend(basis.to_be_bytes());
    }
}
pub(super) fn load_bid(v: &[u8], off: usize) -> Result<(Fee, Option<u128>, usize), ExecError> {
    if v[3] <= 2 {
        let (fee, end) = load(v, off)?;
        return Ok((fee, None, end));
    }
    if v[3] > 4 {
        return Err(BAD);
    }
    let (fee, end) = load_version(v, off, v[3] - 2)?;
    let basis = u128::from_be_bytes(v.get(end..end + 16).ok_or(BAD)?.try_into().map_err(|_| BAD)?);
    Ok((fee, Some(basis), end + 16))
}
