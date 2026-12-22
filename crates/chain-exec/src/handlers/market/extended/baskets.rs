//! Atomic priced bundles and swaps. Maker deliveries are locked at creation.
mod gifts;
use super::*;
use crate::typed::Holding;
use gifts::Leg;
pub(super) const END: u16 = 0x0f8d;
struct Basket {
    lot: Order,
    serials: Vec<u64>,
    extras: Vec<Leg>,
}

fn key(id: &B32) -> Vec<u8> {
    [&[0xe1, 0x17][..], id].concat()
}
fn list(v: &Value) -> Result<Vec<u64>, ExecError> {
    v.as_list().ok_or(BAD)?.iter().map(|n| n.as_uint().map(|x| x as u64).ok_or(BAD)).collect()
}
impl Basket {
    fn put(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), ExecError> {
        let mut v = vec![0xe1, 0x17, 0, 1, self.serials.len() as u8];
        for serial in &self.serials {
            v.extend(serial.to_be_bytes())
        }
        if !self.extras.is_empty() {
            v[3] = 2;
            v.push(self.extras.len() as u8);
            for leg in &self.extras {
                leg.encode(&mut v);
            }
        }
        v.extend(records::encode_value(Order::FAMILY, self.lot.to_fields()).map_err(AccessError::Record)?);
        Ok(s.set(&key(id), v).map_err(AccessError::State)?)
    }
    fn get(s: &dyn StateView, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&key(id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() < 5 || v[..3] != [0xe1, 0x17, 0] || !matches!(v[3], 1 | 2) || v[4] > 16 {
            return Err(BAD);
        }
        let mut off = 5 + 8 * v[4] as usize;
        let serials = v
            .get(5..off)
            .ok_or(BAD)?
            .chunks_exact(8)
            .map(|u| u.try_into().map(u64::from_be_bytes).map_err(|_| BAD))
            .collect::<Result<Vec<_>, _>>()?;
        let mut extras = Vec::new();
        if v[3] == 2 {
            let count = *v.get(off).filter(|n| **n > 0 && **n <= 8).ok_or(BAD)? as usize;
            off += 1;
            let end = off + count * Leg::WIDTH;
            for bytes in v.get(off..end).ok_or(BAD)?.chunks_exact(Leg::WIDTH) {
                extras.push(Leg::decode(bytes)?);
            }
            off = end;
        }
        let lot = typed::from_value(&v[off..])?;
        Ok(Some(Self { serials, lot, extras }))
    }
    fn locks(&self) -> u8 {
        if self.lot.side == side::SELL {
            self.serials.len().max(1) as u8
        } else {
            self.extras.len() as u8
        }
    }
    fn bind(&self, s: &dyn StateView, w: &Work) -> Result<B32, Fail> {
        let mut bind = Abi::tagged("6529.NftLotBind.v1");
        let o = &self.lot;
        if self.serials.is_empty() {
            bind = bind.bytes32(&work_bind(&o.work_id, w))
        }
        for serial in &self.serials {
            let k = keys::unit(&o.work_id, o.class_index, *serial);
            if !records::exists(s, &k)? {
                return Err(Fail::field(codes::NOT_FOUND, 4));
            }
            let u = typed::get::<Unit, _>(s, &k)?;
            if u.vault_hash != ZERO32 {
                return Err(Fail::field(0x3481, 4));
            }
            if u.status == Unit::BURNED {
                return Err(Fail::field(codes::UNIT_STATE, 4));
            }
            bind = bind.bytes32(&unit_bind(&work_bind(&o.work_id, w), o.class_index, *serial, &u))
        }
        for leg in &self.extras {
            let work = typed::get::<Work, _>(s, &keys::work(&leg.work))?;
            bind = bind.bytes32(&order_bind(s, &leg.work, &work, leg.ci, leg.serial)?);
        }
        Ok(bind.hash())
    }
    fn end(&self, s: &mut dyn StateWrite, id: &B32, b: &Block, p: &Params, cause: &B32) -> Result<(), ExecError> {
        let o = &self.lot;
        if o.side == side::BUY || !self.extras.is_empty() {
            if o.pay_asset != p.currency_asset {
                held_money::drop_retired(s, id, &o.pay_asset, &p.currency_asset)?;
            } else {
                let held = held_money::held(&*s, id, &o.pay_asset)?;
                held_money::pay_out(s, id, &o.pay_asset, &word_address(&o.maker).ok_or(BAD)?, held, b.height)?;
            }
        }
        if o.side == side::BUY {
            for leg in &self.extras {
                leg.lock(s, &o.maker, id, b, cause, false).map_err(stop)?;
            }
        } else if self.serials.is_empty() {
            let hk = keys::holding(&o.work_id, o.class_index, &o.maker);
            let mut h = typed::get::<Holding, _>(&*s, &hk)?;
            h.locked = h.locked.checked_sub(o.quantity).ok_or(BAD)?;
            typed::put(s, &hk, &h)?;
        } else {
            for sn in &self.serials {
                let uk = keys::unit(&o.work_id, o.class_index, *sn);
                let mut u = typed::get::<Unit, _>(&*s, &uk)?;
                if u.lock_ref != *id || u.flags & LOCKED == 0 {
                    return Err(BAD);
                }
                u.lock_ref = ZERO32;
                u.flags &= !LOCKED;
                u.history_root = event_root(
                    &u.history_root,
                    event::UNLISTED,
                    b.time_ms,
                    cause,
                    &o.maker,
                    id,
                    class_quantity(o.class_index, 1),
                    0,
                );
                typed::put(s, &uk, &u)?;
            }
        }
        if self.serials.is_empty() || o.side == side::BUY {
            let wk = keys::work(&o.work_id);
            let mut work = typed::get::<Work, _>(&*s, &wk)?;
            work.provenance_root = event_root(
                &work.provenance_root,
                event::UNLISTED,
                b.time_ms,
                cause,
                &o.maker,
                id,
                class_quantity(o.class_index, o.quantity),
                0,
            );
            typed::put(s, &wk, &work)?;
        }
        close_order(s, &o.maker)?;
        Ok(s.delete(&key(id)).map_err(AccessError::State)?)
    }
}
fn pooled_lock(s: &dyn StateView, o: &Order, seller: &B32, field: u32) -> Result<Holding, Fail> {
    let hk = keys::holding(&o.work_id, o.class_index, seller);
    let mut h = typed::get::<Holding, _>(s, &hk)?;
    if h.quantity.saturating_sub(h.locked).saturating_sub(h.granted) < o.quantity {
        return Err(Fail::field(codes::INSUFFICIENT_HOLDING, field));
    }
    h.locked += o.quantity;
    Ok(h)
}
pub(super) fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &[Value], address: &[u8; 20]) -> Result<(), Fail> {
    let n = |i: usize| a[i - 1].as_uint().unwrap_or_default();
    let b = |i: usize| a[i - 1].as_b32().unwrap_or_default();
    let maker = holder_of(address);
    let id = ids::object_id(cx.tx_id, 0, 0x1727);
    let (work_id, ci, side, now, taker) = (b(2), n(3) as u8, n(1) as u8, cx.block.time_ms, b(10));
    let wk = keys::work(&work_id);
    if !records::exists(&*s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let w = typed::get::<Work, _>(&*s, &wk)?;
    if retired(cx.params, &w.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 2));
    }
    if w.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 2));
    }
    let ck = keys::nft_class(&work_id, ci);
    if !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, 3));
    }
    let class = typed::get::<NftClass, _>(&*s, &ck)?;
    if class.binding != no::binding::FREE {
        return Err(Fail::field(0x3418, 3));
    }
    if class.patron_bps != 0 {
        return Err(Fail::field(0x349e, 3));
    }
    if b(7) != cx.params.currency_asset || class.pay_asset != ZERO32 && class.pay_asset != b(7) {
        return Err(Fail::field(codes::ORDER_CURRENCY, 7));
    }
    let expires_ms = n(9) as u64;
    if now >= expires_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 9));
    }
    if expires_ms - now > cx.params.max_order_ms {
        return Err(Fail::field(codes::LIMIT, 9));
    }
    let serials = list(&a[3])?;
    let pooled = class.numbering == no::numbering::NONE;
    if pooled && !serials.is_empty()
        || !pooled
            && (!matches!(class.numbering, no::numbering::AT_MINT | 3) || side == side::SELL && serials.is_empty())
    {
        return Err(Fail::field(codes::UNIT_STATE, 4));
    }
    if !pooled && n(5) > 16 {
        return Err(Fail::field(codes::LIMIT, 5));
    }
    if !pooled && serials.is_empty() && w.mutability != no::mutability::FROZEN {
        return Err(Fail::field(0x3448, 4));
    }
    if taker == maker {
        return Err(Fail::field(codes::SELF_FILL, 10));
    }
    let mk = keys::maker_orders(&maker);
    let mut m = typed::get::<MakerOrders, _>(&*s, &mk)?;
    if m.open >= cx.params.max_open_orders_per_maker.into() {
        return Err(Fail::field(codes::LIMIT, 0));
    }
    let lot = Order {
        work_id,
        class_index: ci,
        maker,
        side,
        quantity: n(5) as u64,
        unit_price: n(6),
        end_unit_price: n(6),
        pay_asset: b(7),
        expires_ms,
        taker,
        bind: b(12),
        maker_fee: fees::read(&*s, &a[10], 11)?,
        min_keep: n(13),
        counter: m.counter,
        ..Default::default()
    };
    let extras = a[7].as_list().ok_or(BAD)?.iter().map(Leg::parse).collect::<Result<Vec<_>, _>>()?;
    let x = Basket { serials, lot, extras };
    let mut reserve = 0u128;
    let mut units = if pooled { 0 } else { x.lot.quantity };
    if n(6) == 0 {
        let leg = Leg {
            work: work_id,
            ci,
            serial: x.serials.first().copied().unwrap_or(0),
            qty: if pooled { x.lot.quantity } else { 1 },
            floor: 0,
        };
        leg.check(&*s, cx, false, 3, 0)?;
    }
    for (i, leg) in x.extras.iter().enumerate() {
        let (individual, charge) = leg.check(&*s, cx, side == side::SELL, 8, i as u32 + 1)?;
        units += u64::from(individual);
        if units > 16 {
            return Err(rule(codes::LIMIT, 8, i as u32 + 1));
        }
        if side == side::SELL {
            reserve += charge;
        }
    }
    if x.bind(&*s, &w)? != x.lot.bind {
        return Err(Fail::field(codes::STALE_VERSION, 12));
    }
    if side == side::BUY {
        reserve = fees::reserve(&x.lot, pooled)?;
    }
    if reserve > market_ext::MAX || money::balance(&*s, HolderKind::Address, &maker, &b(7))? < reserve {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, if side == side::BUY { 6 } else { 8 }));
    }
    if side == side::BUY {
        for leg in &x.extras {
            leg.lock(s, &maker, &id, cx.block, cx.tx_id, true)?;
        }
    } else if pooled {
        let h = pooled_lock(&*s, &x.lot, &maker, 5)?;
        typed::put(s, &keys::holding(&work_id, ci, &maker), &h)?;
    } else {
        for sn in &x.serials {
            let uk = keys::unit(&work_id, ci, *sn);
            let mut u = typed::get::<Unit, _>(&*s, &uk)?;
            if u.status != Unit::HELD || u.holder != maker || u.flags & !Unit::PRIMARY_PENDING != 0 {
                return Err(Fail::field(codes::UNIT_STATE, 4));
            }
            u.flags |= LOCKED;
            u.lock_ref = id;
            u.history_root =
                event_root(&u.history_root, event::LISTED, now, cx.tx_id, &maker, &id, class_quantity(ci, 1), n(6));
            typed::put(s, &uk, &u)?;
        }
    }
    held_money::hold(s, cx.params, address, &id, &b(7), reserve)?;
    m.open += 1;
    typed::put(s, &mk, &m)?;
    x.put(s, &id)?;
    queue::add(s, queue::MARKET, now, Item { kind: END, due_time: expires_ms, object_ref: id, data: vec![x.locks()] })?;
    Ok(())
}

pub(super) fn fill(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &[Value], address: &[u8; 20]) -> Result<(), Fail> {
    let id = a[0].as_b32().ok_or(BAD)?;
    let x = Basket::get(&*s, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    let o = &x.lot;
    let p = holder_of(address);
    let now = cx.block.time_ms;
    if dead(&*s, cx.params, o, now)? {
        return Err(Fail::field(0x3430, 1));
    }
    if p == o.maker {
        return Err(Fail::field(codes::SELF_FILL, 1));
    }
    if o.taker != ZERO32 && o.taker != p {
        return Err(Fail::field(codes::ORDER_PRIVATE, 1));
    }
    let mut ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
    if x.bind(&*s, &ctx.work)? != o.bind {
        return Err(Fail::field(codes::STALE_VERSION, 1));
    }
    let pooled = ctx.class.numbering == no::numbering::NONE;
    let buy = o.side == side::BUY;
    let swap = o.unit_price == 0;
    let floors = a[3].as_list().ok_or(BAD)?;
    let floor = |i: usize| floors.get(i).and_then(Value::as_uint).unwrap_or(0);
    let expected = if buy { x.extras.len() } else { usize::from(swap) };
    if !floors.is_empty() && floors.len() != expected {
        return Err(Fail::field(0x3447, 4));
    }
    let supplied = list(&a[2])?;
    if !supplied.is_empty() && supplied.len() != x.extras.len() {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    let mut need = false;
    let mut extra_moves = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut payment = 0u128;
    for (i, leg) in x.extras.iter().enumerate() {
        let (individual, amount) = leg.check(&*s, cx, !buy, 1, 0)?;
        let mut chosen = leg.clone();
        let sn = supplied.get(i).copied().unwrap_or(0);
        if individual && leg.serial == 0 {
            need = true;
            if sn == 0 {
                return Err(rule(codes::UNIT_STATE, 3, i as u32 + 1));
            }
            chosen.serial = sn;
            chosen.check(&*s, cx, false, 3, i as u32 + 1)?;
        } else if sn != 0 {
            return Err(rule(codes::UNIT_STATE, 3, i as u32 + 1));
        }
        if !seen.insert((chosen.work, chosen.ci, chosen.serial)) {
            return Err(Fail::field(0x3447, 3));
        }
        if buy {
            chosen.floor = floor(i);
            payment += amount;
        }
        extra_moves.push((chosen, amount));
    }
    if !need && !supplied.is_empty() {
        return Err(Fail::field(codes::UNIT_STATE, 3));
    }
    let any = !pooled && x.serials.is_empty();
    let serials = list(&a[1])?;
    if any && serials.len() != o.quantity as usize || !any && !serials.is_empty() {
        return Err(Fail::field(codes::ORDER_QUANTITY, 2));
    }
    let serials = if any {
        serials
    } else if pooled {
        vec![0]
    } else {
        x.serials
    };
    let mut total = o.unit_price * u128::from(o.quantity);
    let limit = a[4].as_uint().ok_or(BAD)?;
    let (seller, buyer) = if buy { (p, o.maker) } else { (o.maker, p) };
    // Verify availability before quoting the fee. Publish the lock only after the price checks.
    let lock = if buy && pooled { Some(pooled_lock(&*s, o, &seller, 1)?) } else { None };
    let taker_fee = fees::read(&*s, &a[5], 6)?;
    if swap && taker_fee.recipient != ZERO32 {
        return Err(Fail::field(0x3447, 6));
    }
    let (fs, fb) = if buy { (taker_fee, o.maker_fee) } else { (o.maker_fee, taker_fee) };
    let mut net = 0u128;
    let mut mark = None;
    let mut lots = Vec::new();
    let mut gifts = Vec::new();
    for (index, serial) in serials.into_iter().enumerate() {
        if swap {
            let leg = Leg {
                work: o.work_id,
                ci: o.class_index,
                serial,
                qty: if pooled { o.quantity } else { 1 },
                floor: floor(0),
            };
            let (_, amount) = leg.check(&*s, cx, false, 1, 0)?;
            payment += amount;
            gifts.push((leg, amount));
            continue;
        }
        let lot = Order {
            serial,
            maker: seller,
            side: side::SELL,
            quantity: if pooled { o.quantity } else { 1 },
            ..o.clone()
        };
        if !buy {
            delivery(&*s, &lot, &id)?
        } else if !pooled {
            let u = typed::get::<Unit, _>(&*s, &keys::unit(&o.work_id, o.class_index, serial))?;
            if u.status != Unit::HELD
                || u.holder != seller
                || u.flags & !Unit::PRIMARY_PENDING != 0
                || any && u.vault_hash != ZERO32
            {
                // Only an any-unit order takes its serials from the fill.
                return Err(if any {
                    rule(codes::UNIT_STATE, 2, index as u32 + 1)
                } else {
                    Fail::field(codes::UNIT_STATE, 1)
                });
            }
        }
        let (charges, kept, primary) = fees::quote(&*s, cx, &ctx, &lot, &buyer, fs, fb, false, None)?;
        total += charges.extra();
        if mark.replace(primary).is_some_and(|x| x != primary) {
            return Err(Fail::field(0x3447, if any { 2 } else { 1 }));
        }
        net += kept;
        lots.push((lot, charges))
    }
    if buy && net < limit || !buy && total > limit {
        return Err(Fail::field(0x3435, 5));
    }
    if !buy && net < o.min_keep * u128::from(o.quantity) {
        return Err(Fail::field(0x343e, 1));
    }
    if !buy {
        if money::balance(&*s, HolderKind::Address, &p, &o.pay_asset)? < total {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 5));
        }
        held_money::hold(s, cx.params, address, &id, &o.pay_asset, total)?
    } else if let Some(h) = lock {
        typed::put(s, &keys::holding(&o.work_id, o.class_index, &seller), &h)?;
    }
    let bid = Bid {
        buyer,
        unit_bid: o.unit_price,
        draw: ZERO32,
        fill: Fill { order_id: id, quantity: o.quantity, limit: total, tx_id: *cx.tx_id },
    };
    for (lot, charges) in lots {
        settle_charged(s, cx.params, cx.block, &mut ctx, &id, &lot, &bid, lot.quantity, o.unit_price, id, charges)?;
    }
    if !swap {
        ctx.write(s, &o.work_id, o.class_index)?;
    }
    if payment > 0 {
        if money::balance(&*s, HolderKind::Address, &p, &o.pay_asset)? < payment {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 5));
        }
        held_money::hold(s, cx.params, address, &id, &o.pay_asset, payment)?;
    }
    // X-G charges a moneyless lot once, even when its SENT history is per unit.
    if let Some((first, _)) = gifts.first() {
        first.pay(s, cx, &id, payment)?;
    }
    for (leg, amount) in gifts {
        leg.deliver(s, cx, &id, &seller, &buyer, true, 1, amount)?;
    }
    for (i, (leg, amount)) in extra_moves.into_iter().enumerate() {
        leg.pay(s, cx, &id, amount)?;
        leg.deliver(s, cx, &id, &buyer, &seller, buy, i as u32 + 1, amount)?;
    }
    if buy {
        let rest = held_money::held(&*s, &id, &o.pay_asset)?;
        held_money::pay_out(s, &id, &o.pay_asset, &word_address(&buyer).ok_or(BAD)?, rest, cx.block.height)?;
    }
    if held_money::held(&*s, &id, &o.pay_asset)? != 0 {
        return Err(BAD.into());
    }
    close_order(s, &o.maker)?;
    s.delete(&key(&id)).map_err(AccessError::State)?;
    Ok(())
}
pub(super) fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, p: B32, pos: u32) -> Result<(), Fail> {
    let x = Basket::get(&*s, &id)?.ok_or(rule(codes::NOT_FOUND, 1, pos))?;
    if p != x.lot.maker && !dead(&*s, cx.params, &x.lot, cx.block.time_ms)? {
        return Err(rule(0x1004, 1, pos));
    }
    x.end(s, &id, cx.block, cx.params, cx.tx_id)?;
    Ok(())
}
pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let [count] = it.data.as_slice() else { return Err(BAD) };
    if *count > 16 {
        return Err(BAD);
    }
    if let Some(x) = Basket::get(&*s, &it.object_ref)? {
        if x.locks() != *count || x.lot.expires_ms != it.due_time {
            return Err(BAD);
        }
        x.end(s, &it.object_ref, &env.block, env.params, &it.object_ref)?;
    }
    Ok(())
}
