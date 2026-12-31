//! Capped numbered sales. A returned mint can be sold. Its unplaced
//! flag survives listing and cancellation and clears on delivery.
use super::*;
use chain_tx::{
    beyond::classes::{cap_covers, CAPPED},
    market_ops::Fee,
};

pub(super) fn covers(p: &Params, c: &NftClass, unit: u128) -> bool {
    c.binding != CAPPED
        || !chain_tx::actions::active(p)
        || (identity::capped_trial(c, &p.rules)
            && cap_covers(c.price, c.binding_arg, &c.binding_ref, unit, p.max_amount))
}

pub(super) fn price(cx: &Cx<'_>, c: &NftClass, unit: u128, field: u32) -> Result<(), Fail> {
    if !covers(cx.params, c, unit) {
        return Err(Fail::field(0x347a, field));
    }
    Ok(())
}

// F_b / q is floored after the fee on the whole trade. Compare
// u + max(0, F_b / q - allowedFee) to the cap to avoid adding to it.
pub(super) fn offer(
    s: &dyn StateView,
    cx: &Cx<'_>,
    key: (&B32, u8),
    class: &NftClass,
    (unit, quantity): (u128, u64),
    buyer: &Fee,
    field: u32,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) || class.binding != CAPPED {
        return Ok(());
    }
    price(cx, class, unit, field)?;
    cx.meter.add(cx.params.prices().read())?;
    let Some(allowed) = identity::fee_cap(s, key.0, key.1)? else {
        return Ok(());
    };
    let q = u128::from(quantity);
    let extra = unit
        .checked_mul(q)
        .and_then(|amount| chain_tx::market_ops::fee(buyer, amount, quantity))
        .and_then(|total| total.checked_div(q))
        .ok_or_else(|| Fail::field(0x1008, field))?;
    let need = unit.checked_add(extra.saturating_sub(allowed)).ok_or_else(|| Fail::field(0x347a, field))?;
    price(cx, class, need, field)
}

/// A lien sale has already tested its bidder in lien_check.
pub fn lien_bid(s: &dyn StateView, cx: &Cx<'_>, o: &Order, unit: u128, buyer: &Fee, field: u32) -> Result<(), Fail> {
    bid(s, cx, o, unit, buyer, field, None)
}

pub(super) fn bid(
    s: &dyn StateView,
    cx: &Cx<'_>,
    o: &Order,
    unit: u128,
    buyer: &Fee,
    field: u32,
    bidder: Option<&B32>,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Ok(());
    }
    cx.meter.add(cx.params.prices().read())?;
    let class = typed::get_present::<NftClass, _>(s, &keys::nft_class(&o.work_id, o.class_index), "auction class")?;
    if let Some(to) = bidder {
        gate::wallet(s, cx, &class, to, field)?;
    }
    offer(s, cx, (&o.work_id, o.class_index), &class, (unit, o.quantity), buyer, field)
}

#[test]
fn a_partial_unit_of_price_does_not_increase_the_bid() {
    assert_eq!(unit_bid(300, 3), 100);
    assert_eq!(unit_bid(302, 3), 100);
    assert_eq!(unit_bid(303, 3), 101);
}
