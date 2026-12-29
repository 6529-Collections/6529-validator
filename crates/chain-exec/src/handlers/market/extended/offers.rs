//! A funded offer on one numbered class. The seller supplies the unit;
//! a fill never scans the class, the holders or other offers.
use super::*;

pub(super) const END: u16 = 0x0f8e;
const MALFORMED: ExecError = ExecError::Invariant("invalid matching offer");
struct Offer {
    order: Order,
    tests: Vec<(u8, u8, u64, u64)>,
}
impl Offer {
    fn put(&self, s: &mut dyn StateWrite, p: &Params, id: &B32) -> Result<(), ExecError> {
        let mut v = Family::Offer.header(p).to_vec();
        v.push(self.tests.len() as u8);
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
        Ok(s.set(&Family::Offer.key(p, id), v).map_err(AccessError::State)?)
    }
    fn get(s: &dyn StateView, p: &Params, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&Family::Offer.key(p, id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() < 5 || v[..3] != Family::Offer.header(p)[..3] || !matches!(v[3], 1 | 2) || !(1..=4).contains(&v[4]) {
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
        Ok(s.delete(&Family::Offer.key(p, id)).map_err(AccessError::State)?)
    }
}

pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if let Some(offer) = Offer::get(&*s, env.params, &it.object_ref)? {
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
    if c.binding != no::binding::FREE && !permits_placement(cx.params, &c) {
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
    {
        gate::wallet(s, cx, &c, &maker, 2)?;
        caps::offer(s, cx, (&work_id, ci), &c, (n(4), n(3) as u64), &maker_fee, 4)?;
    }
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
    if !accepts_any(s, cx, &work_id, &w)? {
        return Err(Fail::field(0x3448, 1));
    }
    ownership::list(s, cx, &work_id, ci, 0, &maker, n(3) as u64)?;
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
    Offer { order, tests }.put(s, cx.params, &id)?;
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
    let mut offer = Offer::get(&*s, cx.params, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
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
    ownership::fold(s, cx, &o.work_id, o.class_index)?;
    let mut ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
    if chain_tx::actions::active(cx.params)
        && ctx.class.binding != no::binding::FREE
        && !permits_placement(cx.params, &ctx.class)
    {
        return Err(Fail::field(0x3418, 1));
    }
    if chain_tx::actions::active(cx.params) && !accepts_any(s, cx, &o.work_id, &ctx.work)? {
        return Err(Fail::field(0x3448, 1));
    }
    if work_bind(&o.work_id, &ctx.work) != o.bind {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    let uk = keys::unit(&o.work_id, o.class_index, serial);
    if !records::exists(&*s, &uk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let u = typed::get::<Unit, _>(&*s, &uk)?;
    if u.vault_hash != ZERO32
        || u.holder != seller
        || u.status != Unit::HELD
        || lock_flags(cx.params, u.flags) & placement_mask(cx.params, &ctx.class) != 0
    {
        return Err(Fail::field(codes::UNIT_STATE, 2));
    }
    cx.meter.add(price::catalogue::CLAUSE * offer.tests.len() as u64)?;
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
    {
        gate::wallet(s, cx, &ctx.class, &o.maker, 1)?;
        caps::offer(s, cx, (&o.work_id, o.class_index), &ctx.class, (price, 1), &o.maker_fee, 1)?;
    }
    let lot = Order { maker: seller, serial, quantity: 1, side: side::SELL, ..o.clone() };
    let fs = fees::read(&*s, taker_fee, 4)?;
    let (charges, net, _) = fees::quote(&*s, cx, &ctx, &lot, &o.maker, fs, o.maker_fee, None, None)?;
    if net < limit {
        return Err(Fail::field(0x3435, 3));
    }
    let bid = Bid {
        buyer: o.maker,
        fill: Fill { order_id: id, quantity: 1, limit: price, tx_id: *cx.tx_id },
        unit_bid: price,
        draw: ZERO32,
    };
    ownership::deliver(s, cx, &lot, &bid.buyer, 1)?;
    settle_charged(s, cx.params, cx.block, &mut ctx, &id, &lot, &bid, 1, price, id, charges)?;
    ctx.write(s, &o.work_id, o.class_index)?;
    o.filled += 1;
    if o.filled == o.quantity {
        offer.close(s, &id, cx.block, cx.params)?
    } else {
        offer.put(s, cx.params, &id)?
    }
    Ok(())
}

enum Cancel {
    Basket(baskets::Basket),
    Offer(Offer),
}

pub(super) fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, entries: &[Value], p: B32) -> Result<(), Fail> {
    // Entries are unique by kind and id. Check every live order before
    // releasing any locks. Its position is always the one the wallet signed.
    let mut releases = Vec::with_capacity(entries.len());
    for (i, v) in entries.iter().enumerate() {
        let Some([Value::Uint(kind), id]) = v.as_struct() else { return Err(MALFORMED.into()) };
        let id = id.as_b32().ok_or(MALFORMED)?;
        let entry = match kind {
            1 => baskets::Basket::get(&*s, cx.params, &id)?.map(Cancel::Basket),
            2 => Offer::get(&*s, cx.params, &id)?.map(Cancel::Offer),
            _ => return Err(MALFORMED.into()),
        };
        let Some(entry) = entry else {
            if layout::catalogue(cx.params) {
                continue;
            }
            return Err(rule(codes::NOT_FOUND, 1, i as u32 + 1));
        };
        let order = match &entry {
            Cancel::Basket(basket) => &basket.lot,
            Cancel::Offer(offer) => &offer.order,
        };
        if p != order.maker && !dead(&*s, cx.params, order, cx.block.time_ms)? {
            return Err(rule(0x1004, 1, i as u32 + 1));
        }
        releases.push((id, entry));
    }
    for (id, entry) in releases {
        match entry {
            Cancel::Basket(basket) => basket.end(s, &id, cx.block, cx.params, cx.tx_id)?,
            Cancel::Offer(offer) => offer.close(s, &id, cx.block, cx.params)?,
        }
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
