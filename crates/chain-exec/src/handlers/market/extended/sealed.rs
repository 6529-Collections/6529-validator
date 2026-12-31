//! First-price sealed bids. A bidder's escrow expires independently of
//! the lot. Each entry is bounded even if no one opens any of the bids.
use super::*;
pub(super) const DAY: u64 = 86_400_000;
pub(super) const END: u16 = 0x0f8b;
pub(super) const BID_END: u16 = 0x0f8c;
struct Sale {
    lot: Order,
    count: u64,
    best_fee: chain_tx::market_ops::Fee,
    basis_at: Option<u128>,
    buyer: B32,
    price: u128,
    seq: u64,
}
struct Deposit {
    commitment: B32,
    asset: B32,
    amount: u128,
    seq: u64,
    until: u64,
    opened: bool,
}
fn bid_key(p: &Params, id: &B32, b: &B32) -> Vec<u8> {
    let mut key = Family::Deposit.key(p, id);
    key.extend(b);
    key
}
fn num<const N: usize>(v: &[u8]) -> Result<[u8; N], ExecError> {
    v.try_into().map_err(|_| BAD)
}
impl Sale {
    fn read(s: &dyn StateView, p: &Params, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&Family::Sealed.key(p, id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() <= 68 || v[..3] != Family::Sealed.header(p)[..3] {
            return Err(BAD);
        }
        let (best_fee, basis_at, off) = fees::load_bid(&v, 68)?;
        Ok(Some(Self {
            best_fee,
            basis_at,
            count: u64::from_be_bytes(num(&v[4..12])?),
            buyer: num(&v[12..44])?,
            price: u128::from_be_bytes(num(&v[44..60])?),
            seq: u64::from_be_bytes(num(&v[60..68])?),
            lot: typed::from_value(&v[off..])?,
        }))
    }
    fn put(&self, s: &mut dyn StateWrite, p: &Params, id: &B32) -> Result<(), ExecError> {
        let mut v = Family::Sealed.header(p).to_vec();
        v.extend(self.count.to_be_bytes());
        v.extend(self.buyer);
        v.extend(self.price.to_be_bytes());
        v.extend(self.seq.to_be_bytes());
        fees::store_bid(&mut v, &self.best_fee, self.basis_at);
        v.extend(records::encode_value(Order::FAMILY, self.lot.to_fields()).map_err(AccessError::Record)?);
        Ok(s.set(&Family::Sealed.key(p, id), v).map_err(AccessError::State)?)
    }
    fn deadline(&self) -> u64 {
        self.lot.expires_ms + DAY + SETTLE
    }
    fn active(&self, s: &dyn StateView, cx: &Cx<'_>) -> Result<(), Fail> {
        let o = &self.lot;
        let w = typed::get_present::<Work, _>(s, &keys::work(&o.work_id), "sealed lot")?;
        if retired(cx.params, &w.birth_currency) {
            return Err(Fail::field(codes::WORK_RETIRED, 1));
        }
        if o.pay_asset != cx.params.currency_asset {
            return Err(Fail::field(codes::ORDER_CURRENCY, 1));
        }
        if order_bind(s, cx, &o.work_id, &w, o.class_index, o.serial)? != o.bind {
            return Err(Fail::field(codes::STALE_VERSION, 1));
        }
        Ok(())
    }
    fn unlock(
        &self,
        s: &mut dyn StateWrite,
        id: &B32,
        now: u64,
        cause: &B32,
        params: &Params,
    ) -> Result<(), ExecError> {
        restore_basis(s, &self.lot, self.basis_at, id, params, now)?;
        release(s, id, &self.lot, now, cause, true)?;
        Ok(s.delete(&Family::Sealed.key(params, id)).map_err(AccessError::State)?)
    }
}
impl Deposit {
    fn read(s: &dyn StateView, p: &Params, id: &B32, b: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&bid_key(p, id, b)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() != 101 || v[..4] != Family::Deposit.header(p) || v[100] > 1 {
            return Err(BAD);
        }
        Ok(Some(Self {
            commitment: num(&v[4..36])?,
            asset: num(&v[36..68])?,
            amount: u128::from_be_bytes(num(&v[68..84])?),
            seq: u64::from_be_bytes(num(&v[84..92])?),
            until: u64::from_be_bytes(num(&v[92..100])?),
            opened: v[100] == 1,
        }))
    }
    fn put(&self, s: &mut dyn StateWrite, p: &Params, id: &B32, b: &B32) -> Result<(), ExecError> {
        let mut v = Family::Deposit.header(p).to_vec();
        v.extend(self.commitment);
        v.extend(self.asset);
        v.extend(self.amount.to_be_bytes());
        v.extend(self.seq.to_be_bytes());
        v.extend(self.until.to_be_bytes());
        v.push(u8::from(self.opened));
        Ok(s.set(&bid_key(p, id, b), v).map_err(AccessError::State)?)
    }
    fn escrow(&self, id: &B32) -> B32 {
        ids::derived_id(id, self.seq, 0x1726)
    }
    fn refund(&self, s: &mut dyn StateWrite, id: &B32, b: &B32, block: &Block, p: &Params) -> Result<(), ExecError> {
        let k = self.escrow(id);
        if self.asset != p.currency_asset {
            held_money::drop_retired(s, &k, &self.asset, &p.currency_asset)?;
        } else {
            let amount = held_money::held(&*s, &k, &self.asset)?;
            held_money::pay_out(s, &k, &self.asset, &word_address(b).ok_or(BAD)?, amount, block.height)?;
        }
        Ok(s.delete(&bid_key(p, id, b)).map_err(AccessError::State)?)
    }
}

pub(super) fn create(
    s: &mut dyn StateWrite,
    p: &Params,
    id: B32,
    lot: Order,
    now: u64,
    basis_at: Option<u128>,
) -> Result<(), Fail> {
    let x = Sale { lot, basis_at, best_fee: Default::default(), count: 0, buyer: ZERO32, price: 0, seq: 0 };
    x.put(s, p, &id)?;
    queue::add(s, queue::MARKET, now, Item { kind: END, due_time: x.deadline(), object_ref: id, data: vec![] })?;
    Ok(())
}

pub(super) fn commit(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    address: &[u8; 20],
    id: B32,
    commitment: B32,
    amount: u128,
) -> Result<(), Fail> {
    let p = holder_of(address);
    let mut x = Sale::read(&*s, cx.params, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    x.active(&*s, cx)?;
    let o = &x.lot;
    let now = cx.block.time_ms;
    if now < o.start_ms || now >= o.expires_ms {
        return Err(Fail::field(0x3441, 1));
    }
    if p == o.maker {
        return Err(Fail::field(codes::SELF_FILL, 1));
    }
    if Deposit::read(&*s, cx.params, &id, &p)?.is_some() {
        return Err(Fail::field(0x3444, 1));
    }
    if amount < o.unit_price * u128::from(o.quantity) {
        return Err(Fail::field(0x3443, 3));
    }
    ownership::bid(s, cx, o, &p)?;
    if money::balance(&*s, HolderKind::Address, &p, &o.pay_asset)? < amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 3));
    }
    let d = Deposit { commitment, asset: o.pay_asset, amount, seq: x.count, until: x.deadline(), opened: false };
    x.count = x.count.checked_add(1).ok_or(Fail::field(codes::LIMIT, 1))?;
    held_money::hold(s, cx.params, address, &d.escrow(&id), &d.asset, amount)?;
    d.put(s, cx.params, &id, &p)?;
    x.put(s, cx.params, &id)?;
    queue::add(s, queue::MARKET, now, Item { kind: BID_END, due_time: d.until, object_ref: id, data: p.to_vec() })?;
    Ok(())
}

// ABI words of the signed Fee are recipient, bps and flat.
pub(super) fn opening(id: &B32, b: &B32, price: u128, fee: &chain_tx::market_ops::Fee, salt: &B32) -> B32 {
    Abi::tagged("6529.NftSealedBid.v1")
        .bytes32(id)
        .bytes32(b)
        .uint(price)
        .bytes32(&fee.recipient)
        .uint(fee.bps.into())
        .uint(fee.flat)
        .bytes32(salt)
        .hash()
}
pub(super) fn reveal(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    b: B32,
    price: u128,
    fee: &Value,
    salt: B32,
) -> Result<(), Fail> {
    let mut x = Sale::read(&*s, cx.params, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    x.active(&*s, cx)?;
    let mut d = Deposit::read(&*s, cx.params, &id, &b)?.ok_or(Fail::field(codes::NOT_FOUND, 2))?;
    if d.opened {
        return Err(Fail::field(0x100c, 2));
    }
    let now = cx.block.time_ms;
    if now < x.lot.expires_ms || now >= x.lot.expires_ms + DAY {
        return Err(Fail::field(0x3441, 1));
    }
    let f = fee.as_struct().and_then(chain_tx::market_ops::Fee::from_fields).ok_or(BAD)?;
    if opening(&id, &b, price, &f, &salt) != d.commitment {
        return Err(Fail::field(0x3442, 5));
    }
    if price < x.lot.unit_price {
        return Err(Fail::field(0x3438, 3));
    }
    caps::bid(s, cx, &x.lot, price, &f, 3, Some(&b))?;
    if fees::funding(price, x.lot.quantity, &f).is_none_or(|v| v > d.amount) {
        return Err(Fail::field(0x3443, 3));
    }
    // A sealed opening can name a principal merged since the commitment.
    if f.recipient != ZERO32 {
        use crate::typed::Principal;
        let p = typed::get::<Principal, _>(&*s, &keys::principal(&f.recipient))?;
        if !matches!(p.kind, Principal::PERSON | Principal::SHARED) {
            return Err(Fail::field(0x100f, 4));
        }
    }
    if price < x.price || price == x.price && d.seq > x.seq {
        return Ok(d.refund(s, &id, &b, cx.block, cx.params)?);
    }
    if x.price != 0 {
        let beaten = Deposit::read(&*s, cx.params, &id, &x.buyer)?.ok_or(BAD)?;
        beaten.refund(s, &id, &x.buyer, cx.block, cx.params)?;
    }
    d.opened = true;
    x.best_fee = f;
    x.buyer = b;
    x.price = price;
    x.seq = d.seq;
    d.put(s, cx.params, &id, &b)?;
    x.put(s, cx.params, &id)?;
    Ok(())
}
pub(super) fn finish(s: &mut dyn StateWrite, cx: &Cx<'_>, p: B32, id: B32, entries: &[Value]) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    cx.meter.add(price::catalogue::SEALED_ENTRY * entries.len() as u64)?;
    let mut remains = false;
    if let Some(x) = Sale::read(&*s, cx.params, &id)? {
        let o = &x.lot;
        let mut ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
        let expired = now >= x.deadline()
            || o.pay_asset != cx.params.currency_asset
            || retired(cx.params, &ctx.work.birth_currency);
        if expired || now < o.expires_ms || x.count == 0 || now >= o.expires_ms + DAY && x.price == 0 {
            if !expired && now < o.expires_ms && p != o.maker {
                return Err(Fail::field(0x1004, 1));
            }
            x.unlock(s, &id, now, cx.tx_id, cx.params)?;
        } else if now < o.expires_ms + DAY {
            return Err(Fail::field(0x3441, 1));
        } else {
            let check = x.active(&*s, cx).and_then(|()| delivery(&*s, cx.params, o, &id, &ctx.class));
            if entries.is_empty() || !matches!(check, Err(Fail::Rule(_))) {
                check?;
                if chain_tx::actions::active(cx.params) {
                    ownership::fold(s, cx, &o.work_id, o.class_index)?;
                    ctx = Settle::read(s, &o.work_id, o.class_index)?;
                    ownership::deliver(s, cx, o, &x.buyer, o.quantity)?;
                }
                let best = Deposit::read(&*s, cx.params, &id, &x.buyer)?.ok_or(BAD)?;
                let bid = Bid {
                    buyer: x.buyer,
                    unit_bid: x.price,
                    draw: ZERO32,
                    fill: Fill { order_id: id, quantity: o.quantity, limit: best.amount, tx_id: *cx.tx_id },
                };
                let lot = Order { unit_price: x.price, ..o.clone() };
                let charges =
                    fees::quote(&*s, cx, &ctx, &lot, &x.buyer, o.maker_fee, x.best_fee, Some(&id), x.basis_at)?.0;
                settle_charged(
                    s,
                    cx.params,
                    cx.block,
                    &mut ctx,
                    &id,
                    o,
                    &bid,
                    o.quantity,
                    x.price,
                    best.escrow(&id),
                    charges,
                )?;
                ctx.write(s, &o.work_id, o.class_index)?;
                best.refund(s, &id, &x.buyer, cx.block, cx.params)?;
                close_order(s, &o.maker)?;
                s.delete(&Family::Sealed.key(cx.params, &id)).map_err(AccessError::State)?;
            } else {
                remains = true
            }
        }
    }
    for v in entries {
        let b = v.as_b32().ok_or(BAD)?;
        if let Some(d) = Deposit::read(&*s, cx.params, &id, &b)? {
            if remains && d.opened {
                continue;
            }
            d.refund(s, &id, &b, cx.block, cx.params)?;
        }
    }
    Ok(())
}

pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let id = &it.object_ref;
    match it.kind {
        END if it.data.is_empty() => {
            if let Some(x) = Sale::read(&*s, env.params, id)? {
                if it.due_time != x.deadline() {
                    return Err(BAD);
                }
                x.unlock(s, id, env.block.time_ms, &ZERO32, env.params)?;
            }
        }
        BID_END => {
            let b = num(&it.data)?;
            if let Some(d) = Deposit::read(&*s, env.params, id, &b)? {
                if it.due_time != d.until {
                    return Err(BAD);
                }
                d.refund(s, id, &b, &env.block, env.params)?;
            }
        }
        _ => return Err(BAD),
    }
    Ok(())
}

pub(super) fn court_strip(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: &B32,
    check: impl FnOnce(&Order) -> Result<(), Fail>,
) -> Result<bool, Fail> {
    let Some(sale) = Sale::read(s, cx.params, id)? else { return Ok(false) };
    check(&sale.lot)?;
    // This sealed format stores deposits by bidder, without an index. Once
    // a deposit exists only the normal settlement can close the auction.
    if sale.count != 0 {
        return Err(Fail::field(0x341a, 0));
    }
    sale.unlock(s, id, cx.block.time_ms, cx.tx_id, cx.params)?;
    Ok(true)
}
