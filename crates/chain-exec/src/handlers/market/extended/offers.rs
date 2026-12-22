//! A funded offer on one numbered class. The seller supplies the unit;
//! a fill never scans the class, the holders or other offers.
use super::*;

pub(super) const END: u16 = 0x0f8e;
const MALFORMED: ExecError = ExecError::Invariant("invalid matching offer");
struct Offer {
    order: Order,
    tests: Vec<(u8, u8, u64, u64)>,
}
fn k(id: &B32) -> Vec<u8> {
    [&[0xe1, 0x18][..], id].concat()
}
impl Offer {
    fn put(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
        let mut v = vec![0xe1, 0x18, 0, 1, self.tests.len() as u8];
        let extended = self.tests.iter().any(|c| c.0 > 3);
        if extended {
            v[3] = 2;
        }
        for (field, arg, lo, hi) in &self.tests {
            v.push(*field);
            if extended {
                v.push(*arg);
            }
            v.extend(lo.to_be_bytes());
            v.extend(hi.to_be_bytes());
        }
        v.extend(records::encode_value(Order::FAMILY, self.order.to_fields()).map_err(AccessError::Record)?);
        Ok(s.set(&k(id), v).map_err(AccessError::State)?)
    }
    fn get(s: &dyn StateView, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&k(id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() < 5 || v[..3] != [0xe1, 0x18, 0] || !matches!(v[3], 1 | 2) || !(1..=4).contains(&v[4]) {
            return Err(MALFORMED);
        }
        let width = if v[3] == 1 { 17 } else { 18 };
        let offset = 5 + width * v[4] as usize;
        let mut tests = vec![];
        for c in v.get(5..offset).ok_or(MALFORMED)?.chunks_exact(width) {
            let field = c[0];
            let arg = if width == 17 { 0 } else { c[1] };
            let c = &c[width - 17..];
            tests.push((
                field,
                arg,
                u64::from_be_bytes(c[1..9].try_into().map_err(|_| MALFORMED)?),
                u64::from_be_bytes(c[9..].try_into().map_err(|_| MALFORMED)?),
            ))
        }
        let order = typed::from_value(&v[offset..])?;
        Ok(Some(Self { order, tests }))
    }
    fn close(&self, s: &mut dyn StateWrite, id: &B32, b: &Block, p: &Params) -> Result<(), ExecError> {
        let o = &self.order;
        if o.pay_asset != p.currency_asset {
            held_money::drop_retired(s, id, &o.pay_asset, &p.currency_asset)?;
        } else {
            let total = held_money::held(&*s, id, &o.pay_asset)?;
            held_money::pay_out(s, id, &o.pay_asset, &word_address(&o.maker).ok_or(MALFORMED)?, total, b.height)?;
        }
        close_order(s, &o.maker)?;
        Ok(s.delete(&k(id)).map_err(AccessError::State)?)
    }
}

pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if let Some(offer) = Offer::get(&*s, &it.object_ref)? {
        if it.due_time != offer.order.expires_ms {
            return Err(MALFORMED);
        }
        offer.close(s, &it.object_ref, &env.block, env.params)?;
    }
    Ok(())
}

pub(super) fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &[Value], addr: &[u8; 20]) -> Result<(), Fail> {
    let maker = holder_of(addr);
    let n = |i: usize| a[i - 1].as_uint().unwrap_or_default();
    let b = |i: usize| a[i - 1].as_b32().unwrap_or_default();
    let (work_id, ci, pay_asset, expires_ms, taker, bind) = (b(1), n(2) as u8, b(5), n(6) as u64, b(7), b(9));
    let now = cx.block.time_ms;
    let wk = keys::work(&work_id);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let w = typed::get::<Work, _>(&*s, &wk)?;
    if retired(cx.params, &w.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 1));
    }
    if w.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 1));
    }
    let ck = keys::nft_class(&work_id, ci);
    if !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let c = typed::get::<NftClass, _>(&*s, &ck)?;
    if c.binding != no::binding::FREE {
        return Err(Fail::field(0x3418, 2));
    }
    if pay_asset != cx.params.currency_asset {
        return Err(Fail::field(codes::ORDER_CURRENCY, 5));
    }
    if now >= expires_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 6));
    }
    if expires_ms - now > cx.params.max_order_ms {
        return Err(Fail::field(codes::LIMIT, 6));
    }
    if bind != work_bind(&work_id, &w) {
        return Err(Fail::field(codes::STALE_VERSION, 9));
    }
    if taker == maker {
        return Err(Fail::field(codes::SELF_FILL, 7));
    }
    let mk = keys::maker_orders(&maker);
    let mut m = typed::get::<MakerOrders, _>(&*s, &mk)?;
    if m.open >= cx.params.max_open_orders_per_maker.into() {
        return Err(Fail::field(codes::LIMIT, 0));
    }
    let maker_fee = fees::read(&*s, &a[7], 8)?;
    let gross = n(3) * n(4);
    let total = gross + 2 * chain_tx::market_ops::fee(&maker_fee, gross, n(3) as u64).ok_or(BAD)?;
    if money::balance(&*s, HolderKind::Address, &maker, &pay_asset)? < total {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 4));
    }
    if c.numbering != no::numbering::AT_MINT
        && !(c.numbering == 3 && cx.params.rules.runs(chain_tx::nft_works::SEED_FINALIZE, 1))
    {
        return Err(Fail::field(codes::UNIT_STATE, 2));
    }
    if w.mutability != no::mutability::FROZEN {
        return Err(Fail::field(0x3448, 1));
    }
    let order = Order {
        maker,
        maker_fee,
        side: side::BUY,
        work_id,
        class_index: ci,
        quantity: n(3) as u64,
        unit_price: n(4),
        end_unit_price: n(4),
        pay_asset,
        expires_ms,
        taker,
        bind,
        counter: m.counter,
        ..Default::default()
    };
    let mut tests = vec![];
    for clause in a[9].as_list().ok_or(MALFORMED)? {
        let v = clause.as_struct().ok_or(MALFORMED)?;
        tests.push((
            v[0].as_uint().ok_or(MALFORMED)? as u8,
            v[1].as_uint().ok_or(MALFORMED)? as u8,
            v[2].as_uint().ok_or(MALFORMED)? as u64,
            v[3].as_uint().ok_or(MALFORMED)? as u64,
        ))
    }
    let id = ids::object_id(cx.tx_id, 0, 0x1728);
    held_money::hold(s, cx.params, addr, &id, &pay_asset, total)?;
    m.open += 1;
    typed::put(s, &mk, &m)?;
    Offer { order, tests }.put(s, &id)?;
    queue::add(s, queue::MARKET, now, Item { kind: END, due_time: expires_ms, object_ref: id, data: vec![] })?;
    Ok(())
}
pub(super) fn fill(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    serial: u64,
    limit: u128,
    seller: B32,
    taker_fee: &Value,
) -> Result<(), Fail> {
    let mut offer = Offer::get(&*s, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    let o = &mut offer.order;
    let now = cx.block.time_ms;
    if dead(&*s, cx.params, o, now)? {
        return Err(Fail::field(0x3430, 1));
    }
    if o.taker != ZERO32 && o.taker != seller {
        return Err(Fail::field(codes::ORDER_PRIVATE, 1));
    }
    if seller == o.maker {
        return Err(Fail::field(codes::SELF_FILL, 1));
    }
    let mut ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
    if work_bind(&o.work_id, &ctx.work) != o.bind {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    let uk = keys::unit(&o.work_id, o.class_index, serial);
    if !records::exists(&*s, &uk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let u = typed::get::<Unit, _>(&*s, &uk)?;
    if u.vault_hash != ZERO32 || u.holder != seller || u.status != Unit::HELD || u.flags & !Unit::PRIMARY_PENDING != 0 {
        return Err(Fail::field(codes::UNIT_STATE, 2));
    }
    cx.meter.add(300 * offer.tests.len() as u64)?;
    for (field, arg, lo, hi) in &offer.tests {
        let val = match field {
            1 => serial,
            2 => u.holder_count.into(),
            3 => u.sale_count.into(),
            4 => u.state_index.into(),
            5 => u.content_version.into(),
            6 => seed_word(&u, *arg).ok_or(Fail::field(0x3445, 2))?,
            _ => return Err(MALFORMED.into()),
        };
        if val < *lo || val > *hi {
            return Err(Fail::field(0x3445, 2));
        }
    }
    let price = o.unit_price;
    let lot = Order { maker: seller, serial, quantity: 1, side: side::SELL, ..o.clone() };
    let fs = fees::read(&*s, taker_fee, 4)?;
    let (charges, net, _) = fees::quote(&*s, cx, &ctx, &lot, &o.maker, fs, o.maker_fee, false, None)?;
    if net < limit {
        return Err(Fail::field(0x3435, 3));
    }
    let bid = Bid {
        buyer: o.maker,
        fill: Fill { order_id: id, quantity: 1, limit: price, tx_id: *cx.tx_id },
        unit_bid: price,
        draw: ZERO32,
    };
    settle_charged(s, cx.params, cx.block, &mut ctx, &id, &lot, &bid, 1, price, id, charges)?;
    ctx.write(s, &o.work_id, o.class_index)?;
    o.filled += 1;
    if o.filled == o.quantity {
        offer.close(s, &id, cx.block, cx.params)?
    } else {
        offer.put(s, &id)?
    }
    Ok(())
}

pub(super) fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, entries: &[Value], p: B32) -> Result<(), Fail> {
    for (i, v) in entries.iter().enumerate() {
        let id = v.as_struct().ok_or(MALFORMED)?[1].as_b32().ok_or(MALFORMED)?;
        if v.as_struct().ok_or(MALFORMED)?[0].as_uint() == Some(1) {
            baskets::cancel(s, cx, id, p, i as u32 + 1)?;
            continue;
        }
        let offer = Offer::get(&*s, &id)?.ok_or(rule(codes::NOT_FOUND, 1, i as u32 + 1))?;
        if p != offer.order.maker && !dead(&*s, cx.params, &offer.order, cx.block.time_ms)? {
            return Err(rule(0x1004, 1, i as u32 + 1));
        }
        offer.close(s, &id, cx.block, cx.params)?;
    }
    Ok(())
}

fn seed_word(unit: &Unit, arg: u8) -> Option<u64> {
    if !matches!(unit.seed_state, 2 | 3) {
        return None;
    }
    let i = usize::from(arg);
    Some(u64::from_be_bytes(unit.seed.get(i..i + 8)?.try_into().ok()?))
}

#[test]
fn seed_clause_requires_a_final_source_and_eight_bytes() {
    let mut u = Unit { seed_state: 1, ..Default::default() };
    let expected = 0x0102030405060708u64;
    u.seed[24..].copy_from_slice(&expected.to_be_bytes());
    assert_eq!(seed_word(&u, 24), None);
    for source in [2, 3] {
        u.seed_state = source;
        assert_eq!(seed_word(&u, 24), Some(expected));
        assert_eq!(seed_word(&u, 25), None);
    }
}
