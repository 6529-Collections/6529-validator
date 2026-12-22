//! N-K pooled highs. Calls on a Holding run before its quantity changes.
//! Products can be 191 bits. The quotient and remainder stay separate
//! until the last lot, so no per-lot floor enters a royalty or minHigh.
use crate::{
    error::ExecError,
    typed::{Holding, Lot, NftClass},
};
#[cfg(test)]
use chain_econ::arith::mul_div_rem;
use chain_tx::nft_ops::{numbering, resale_base};
const BAD: ExecError = ExecError::Invariant("invalid NFT high lots");
pub(crate) const MAX_LOTS: usize = 8;

pub(crate) fn active(c: &NftClass, now: u64) -> bool {
    let terms = if c.next_resale_ms != 0 && now >= c.next_resale_ms { &c.next_resale } else { &c.resale };
    matches!(c.numbering, numbering::NONE | numbering::ON_CLAIM) && terms.base == resale_base::NEW_HIGH
}

pub(crate) fn total(v: &[Lot]) -> Result<u64, ExecError> {
    v.iter().try_fold(0u64, |n, l| if l.quantity == 0 { Err(BAD) } else { n.checked_add(l.quantity).ok_or(BAD) })
}

fn loss(hi: u128, q: u64) -> (u128, u64) {
    let low = (hi as u64 as u128) * u128::from(q);
    ((hi >> 64) * u128::from(q) + (low >> 64), low as u64)
}

fn sorted(v: &mut Vec<Lot>) -> Result<(), ExecError> {
    total(v)?;
    v.sort_by_key(|l| std::cmp::Reverse(l.high));
    v.dedup_by(|a, b| {
        if a.high == b.high {
            b.quantity += a.quantity;
            true
        } else {
            false
        }
    });
    Ok(())
}
pub(crate) fn merge(dst: &mut Vec<Lot>, mut incoming: Vec<Lot>) -> Result<(), ExecError> {
    dst.append(&mut incoming);
    sorted(dst)?;
    while dst.len() > MAX_LOTS {
        let i = dst
            .windows(2)
            .enumerate()
            .min_by_key(|(_, pair)| (loss(pair[0].high - pair[1].high, pair[0].quantity), pair[1].high))
            .ok_or(BAD)?
            .0;
        let removed = dst.remove(i);
        dst[i].quantity += removed.quantity;
    }
    Ok(())
}

pub(crate) fn split(src: &mut Vec<Lot>, mut q: u64, highest: bool) -> Result<Vec<Lot>, ExecError> {
    if total(src)? < q {
        return Err(BAD);
    }
    sorted(src)?;
    let mut out = Vec::new();
    while q > 0 {
        let i = if highest { 0 } else { src.len() - 1 };
        let l = &mut src[i];
        let quantity = q.min(l.quantity);
        out.push(Lot { quantity, high: l.high });
        q -= quantity;
        l.quantity -= quantity;
        if l.quantity == 0 {
            src.remove(i);
        }
    }
    if !highest {
        out.reverse();
    }
    Ok(out)
}

pub(crate) fn place(h: &mut Holding) -> Result<(), ExecError> {
    let free = h.quantity.checked_sub(h.lots_out).ok_or(BAD)?;
    if free > 0 && h.lots.is_empty() {
        h.lots.push(Lot { quantity: free, high: h.avg_basis });
    }
    if h.lots.len() > MAX_LOTS || h.lots.windows(2).any(|p| p[0].high <= p[1].high) || total(&h.lots)? != free {
        return Err(BAD);
    }
    Ok(())
}

pub(crate) fn take(h: &mut Holding, q: u64, highest: bool) -> Result<Vec<Lot>, ExecError> {
    place(h)?;
    split(&mut h.lots, q, highest)
}
pub(crate) fn acquire(h: &mut Holding, mut incoming: Vec<Lot>, q: u64, basis: u128) -> Result<(), ExecError> {
    if incoming.is_empty() && q > 0 {
        incoming.push(Lot { quantity: q, high: basis });
    }
    if total(&incoming)? != q {
        return Err(BAD);
    }
    place(h)?;
    merge(&mut h.lots, incoming)
}

#[cfg(test)]
pub(crate) fn enough(lots: &[Lot], price: u128, min: u128) -> Result<bool, ExecError> {
    let q = u128::from(total(lots)?);
    if q == 0 {
        return Err(BAD);
    }
    let mut sum = 0u128;
    let mut rem = 0u128;
    for l in lots {
        let (v, r) = mul_div_rem(l.high.max(price), u128::from(l.quantity), q).ok_or(BAD)?;
        sum += v;
        rem += r;
    }
    Ok(sum + rem / q >= min)
}

#[cfg(test)]
pub(crate) fn gain(lots: &[Lot], price: u128, bps: u16) -> Result<u128, ExecError> {
    let mut sum = 0u128;
    let mut rem = 0u128;
    for l in lots {
        let Some((v, r)) = mul_div_rem(price.saturating_sub(l.high), u128::from(l.quantity) * u128::from(bps), 10000)
        else {
            return Ok(u128::MAX);
        };
        sum = sum.saturating_add(v);
        rem += r;
    }
    Ok(sum.saturating_add(rem / 10000))
}

// A recipient that did not sign can never have its highs merged down.
pub(crate) fn room(h: &mut Holding, incoming: &[Lot]) -> Result<bool, ExecError> {
    place(h)?;
    let mut combined = h.lots.clone();
    combined.extend_from_slice(incoming);
    sorted(&mut combined)?;
    Ok(combined.len() <= MAX_LOTS)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lot(q: u64, h: u128) -> Lot {
        Lot { quantity: q, high: h }
    }
    #[test]
    fn first_write_places_only_free_units_and_both_directions_preserve_order() {
        let mut h = Holding { quantity: 8, lots_out: 2, avg_basis: 15, ..Default::default() };
        acquire(&mut h, vec![lot(2, 6), lot(1, 40)], 3, 0).unwrap();
        h.quantity += 3;
        assert_eq!(take(&mut h, 2, true).unwrap(), vec![lot(1, 40), lot(1, 15)]);
        h.quantity -= 2;
        assert_eq!(take(&mut h, 3, false).unwrap(), vec![lot(1, 15), lot(2, 6)]);
        assert_eq!(h.lots, vec![lot(4, 15)]);
    }
    #[test]
    fn lower_pair_wins_ties_and_one_floor_survives_wide_totals() {
        let mut v = (1..=9).map(|i| lot(1, i)).collect();
        merge(&mut v, vec![]).unwrap();
        assert_eq!(v.len(), 8);
        assert_eq!(v[7], lot(2, 1));
        let q = i64::MAX as u64;
        let h = 21 * 10u128.pow(27);
        let v = [lot(q - 1, h), lot(1, h - 1)];
        assert!(!enough(&v, 1, h).unwrap());
        assert!(enough(&v, 1, h - 1).unwrap());
        assert_eq!(gain(&[lot(1, 1), lot(1, 0)], 6, 1000), Ok(1));
        assert!(loss(h, q) > loss(h - 1, q));
    }
}
