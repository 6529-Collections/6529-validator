//! Auctions, baskets and offers. Pooled and numbered lots use the
//! listing lock and the same primary and resale distributions as a fill.
use super::*;
mod baskets;
mod fees;
mod offers;
mod resale;
mod sales;
pub use sales::has_open_sales;
mod sealed;
use crate::{params::Env, typed::Record};
use chain_state::records::AccessError;
use chain_tx::{market_ext, schema::Value};
pub use resale::{cancel_resale, lower_or_equal};

const END: u16 = 0x0f88;
const EXTEND: u64 = 600_000;
const MAX_EXTEND: u64 = 86_400_000;
const SETTLE: u64 = 604_800_000;
const BAD: ExecError = ExecError::Invariant("invalid auction record");

impl Charges {
    fn extra(&self) -> u128 {
        self.fb + self.extra_right + self.extra_primary
    }
}

pub(crate) struct Auction {
    pub(crate) lot: Order,
    pub(crate) hard: u64,
    pub(crate) buyer: B32,
    pub(crate) tx: B32,
    pub(crate) price: u128,
    pub(crate) best_fee: chain_tx::market_ops::Fee,
    pub(crate) basis_at: Option<u128>,
}

pub(crate) fn lien_fee(s: &dyn StateView, v: &Value) -> Result<chain_tx::market_ops::Fee, Fail> {
    fees::read(s, v, 3)
}

pub(crate) fn key(p: &Params, id: &B32) -> Vec<u8> {
    Family::Auction.key(p, id)
}

impl Auction {
    // The best bid precedes the complete Order. The version determines
    // whether there is a fee or a pooled basis.
    pub(crate) fn put(&self, s: &mut dyn StateWrite, p: &Params, id: &B32) -> Result<(), ExecError> {
        let mut v = Family::Auction.header(p).to_vec();
        v.extend(self.hard.to_be_bytes());
        v.extend(self.buyer);
        v.extend(self.tx);
        v.extend(self.price.to_be_bytes());
        fees::store_bid(&mut v, &self.best_fee, self.basis_at);
        v.extend(records::encode_value(Order::FAMILY, self.lot.to_fields()).map_err(AccessError::Record)?);
        Ok(s.set(&key(p, id), v).map_err(AccessError::State)?)
    }
    pub(crate) fn read(s: &dyn StateView, p: &Params, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&key(p, id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() <= 92 || v[..3] != Family::Auction.header(p)[..3] {
            return Err(BAD);
        }
        let (best_fee, basis_at, off) = fees::load_bid(&v, 92)?;
        Ok(Some(Self {
            best_fee,
            basis_at,
            hard: u64::from_be_bytes(v[4..12].try_into().map_err(|_| BAD)?),
            buyer: v[12..44].try_into().map_err(|_| BAD)?,
            tx: v[44..76].try_into().map_err(|_| BAD)?,
            price: u128::from_be_bytes(v[76..92].try_into().map_err(|_| BAD)?),
            lot: typed::from_value(&v[off..])?,
        }))
    }
    pub(crate) fn refund(&self, id: B32, s: &mut dyn StateWrite, p: &Params, h: u64) -> Result<(), ExecError> {
        if self.price == 0 {
            return Ok(());
        }
        let cur = self.lot.pay_asset;
        if cur != p.currency_asset {
            held_money::drop_retired(s, &id, &cur, &p.currency_asset)?;
        } else {
            let held = held_money::held(&*s, &id, &cur)?;
            held_money::pay_out(s, &id, &cur, &word_address(&self.buyer).ok_or(BAD)?, held, h)?;
        }
        Ok(())
    }
    fn unwind(&self, s: &mut dyn StateWrite, id: &B32, b: &Block, p: &Params, cause: &B32) -> Result<(), ExecError> {
        self.refund(*id, s, p, b.height)?;
        restore_basis(s, &self.lot, self.basis_at, id, p, b.time_ms)?;
        release(s, id, &self.lot, b.time_ms, cause, true)?;
        Ok(s.delete(&key(p, id)).map_err(AccessError::State)?)
    }
}

// N-K excludes an auction's pooled quantity from subsequent purchases.
// Release blends only the returning lot. Sale leaves the average alone.
fn hold_basis(s: &mut dyn StateWrite, o: &Order, _id: &B32, _cx: &Cx<'_>) -> Result<Option<u128>, ExecError> {
    if o.serial != 0 {
        return Ok(None);
    }
    let k = keys::holding(&o.work_id, o.class_index, &o.maker);
    let mut h = typed::get::<crate::typed::Holding, _>(&*s, &k)?;
    if chain_tx::actions::active(&_cx.params.rules) {
        let c = typed::get::<NftClass, _>(&*s, &keys::nft_class(&o.work_id, o.class_index))?;
        if crate::handlers::nft::lots::active(&c, _cx.block.time_ms) {
            high::reserve(s, _cx.params, _id, &mut h, o.quantity)?;
        }
    }
    h.lots_out = h.lots_out.checked_add(o.quantity).filter(|n| *n <= h.quantity).ok_or(BAD)?;
    typed::put(s, &k, &h)?;
    Ok(Some(h.avg_basis))
}
fn restore_basis(
    s: &mut dyn StateWrite,
    o: &Order,
    basis_at: Option<u128>,
    _id: &B32,
    _params: &Params,
    _now: u64,
) -> Result<(), ExecError> {
    let Some(basis) = basis_at else { return Ok(()) };
    let k = keys::holding(&o.work_id, o.class_index, &o.maker);
    let mut h = typed::get::<crate::typed::Holding, _>(&*s, &k)?;
    let free = h.quantity.checked_sub(h.lots_out).ok_or(BAD)?;
    if chain_tx::actions::active(&_params.rules) {
        if let Some(group) = high::release(s, _params, _id, o.quantity)? {
            let c = typed::get::<NftClass, _>(&*s, &keys::nft_class(&o.work_id, o.class_index))?;
            if crate::handlers::nft::lots::active(&c, _now) {
                crate::handlers::nft::lots::acquire(&mut h, group, o.quantity, basis)?;
            }
        }
    }
    h.avg_basis = crate::handlers::nft::blend(h.avg_basis, free, basis, o.quantity).map_err(stop)?;
    h.lots_out = h.lots_out.checked_sub(o.quantity).ok_or(BAD)?;
    typed::put(s, &k, &h)?;
    Ok(())
}
fn reserve(s: &dyn StateView, now: u64, o: &Order, _params: &Params) -> Result<(), Fail> {
    let c = typed::get::<NftClass, _>(s, &keys::nft_class(&o.work_id, o.class_index))?;
    if !matches!(c.gift_rule, no::gift::FALLBACK | no::gift::NONE) {
        return Ok(());
    }
    let basis = if o.serial == 0 {
        typed::get::<crate::typed::Holding, _>(s, &keys::holding(&o.work_id, o.class_index, &o.maker))?.avg_basis
    } else {
        let u = typed::get::<Unit, _>(s, &keys::unit(&o.work_id, o.class_index, o.serial))?;
        if u.flags & Unit::PRIMARY_PENDING != 0 {
            return Ok(());
        }
        u.basis
    };
    if o.serial == 0 && high::active(_params, &c, now) {
        let highest = crate::handlers::nft::lots::take(&mut high::seller(s, o)?, 1, true)?;
        if high::royalty(&c, now, &highest, o.unit_price)? > o.unit_price {
            return Err(Fail::field(0x3434, 6));
        }
        return Ok(());
    }
    if fees::royalty(&c, now, 1, o.unit_price, basis)? > o.unit_price {
        return Err(Fail::field(0x3434, 6));
    }
    Ok(())
}
fn accepts_any(_s: &dyn StateView, _cx: &Cx<'_>, _id: &B32, w: &Work) -> Result<bool, Fail> {
    if chain_tx::actions::active(_cx.params) && ownership::has_machine(_s, _id)? {
        return Ok(false);
    }
    Ok(w.mutability == no::mutability::FROZEN)
}

fn delivery(s: &dyn StateView, p: &Params, o: &Order, id: &B32, class: &NftClass) -> Result<(), Fail> {
    if o.serial == 0 {
        let h = typed::get::<crate::typed::Holding, _>(s, &keys::holding(&o.work_id, o.class_index, &o.maker))?;
        if h.locked < o.quantity || h.quantity.saturating_sub(h.granted) < h.locked {
            return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 1));
        }
    } else {
        let u = typed::get::<Unit, _>(s, &keys::unit(&o.work_id, o.class_index, o.serial))?;
        if u.holder != o.maker
            || u.status != Unit::HELD
            || lock_flags(p, u.flags) & placement_mask(p, class) != LOCKED
            || u.lock_ref != *id
        {
            return Err(Fail::field(codes::UNIT_STATE, 1));
        }
    }
    Ok(())
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    market_ext::check(code, body, cx.header, &cx.params.rules)?;
    execute(s, cx, code, body)
}

// The dispatcher has checked the decoded body against its signed version.
// Running the version-one check again would reject a valid BASKET_FILL v2.
pub(in crate::handlers) fn run_checked(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    body: &chain_tx::devnet::Body,
) -> Result<(), Fail> {
    execute(s, cx, body.row().code, body.value())
}

fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let a = body.as_struct().ok_or(BAD)?;
    if code == 0x1427 {
        return resale::lower(s, cx, a);
    }
    let Signer::PreIdentity { address } = cx.signer else { return Err(Fail::field(0x020d, 0)) };
    let n = |i: usize| a[i - 1].as_uint().unwrap_or_default();
    let b = |i: usize| a[i - 1].as_b32().unwrap_or_default();
    let p = holder_of(address);
    let now = cx.block.time_ms;
    match code {
        0x1421 => batch(s, cx, n(1) == 2, a[1].as_list().ok_or(BAD)?, n(3)),
        0x1425 => sales::bid(s, cx, a, address),
        0x1426 => sales::settle_bids(s, cx, b(1), n(2) as u8, a[2].as_list().ok_or(BAD)?),
        0x1428 => sealed::commit(s, cx, address, b(1), b(2), n(3)),
        0x1429 => sealed::reveal(s, cx, b(1), b(2), n(3), &a[3], b(5)),
        0x142a => sealed::finish(s, cx, p, b(1), a[1].as_list().ok_or(BAD)?),
        0x142b | 0x142c => {
            // An extra can fail after the lot is priced. Publish only a whole basket.
            let mut draft = chain_state::Overlay::new(&*s);
            if code == 0x142b {
                baskets::create(&mut draft, cx, a, address)?;
            } else {
                baskets::fill(&mut draft, cx, a, address)?;
            }
            for (k, v) in draft.into_diff() {
                match v {
                    Some(bytes) => s.set(&k, bytes),
                    None => s.delete(&k),
                }
                .map_err(AccessError::State)?;
            }
            Ok(())
        }
        0x142d => offers::create(s, cx, a, address),
        0x142e => offers::fill(s, cx, b(1), n(2) as u64, n(3), p, &a[3]),
        0x142f => offers::cancel(s, cx, a[0].as_list().ok_or(BAD)?, p),
        0x1420 => {
            if b(1) != p {
                return Err(Fail::field(0x1004, 1));
            }
            let k = keys::maker_orders(&p);
            let mut m = typed::get::<MakerOrders, _>(&*s, &k)?;
            if m.counter != n(2) as u64 {
                return Err(Fail::field(0x1001, 2));
            }
            m.counter = m.counter.checked_add(1).ok_or(Fail::field(0x1008, 2))?;
            typed::put(s, &k, &m)?;
            Ok(())
        }
        0x1422 => {
            let end = n(9) as u64;
            if end.saturating_sub(now) > 30 * MAX_EXTEND {
                return Err(Fail::field(codes::LIMIT, 9));
            }
            let sealed = n(1) == 3;
            if sealed && end.saturating_sub(now.max(n(8) as u64)) < sealed::DAY {
                return Err(Fail::field(codes::LIMIT, 9));
            }
            let id = ids::object_id(cx.tx_id, 0, if sealed { 0x1725 } else { 0x1721 });
            let order = OrderCreate {
                side: side::SELL,
                work_id: b(2),
                class_index: n(3) as u8,
                serial: n(4) as u64,
                quantity: n(5) as u64,
                unit_price: n(6),
                end_unit_price: n(6),
                pay_asset: b(7),
                start_ms: n(8) as u64,
                expires_ms: end,
                taker: ZERO32,
                maker_fee: Default::default(),
                bind: b(11),
                min_keep: 0,
            };
            let seller_fee = fees::read(&*s, &a[9], 10)?;
            let mut lot = lock_listing(s, cx, &order, id, false)?;
            reserve(&*s, now, &lot, cx.params)?;
            lot.min_keep = n(12);
            lot.maker_fee = seller_fee;
            let basis_at = hold_basis(s, &lot, &id, cx)?;
            if sealed {
                return sealed::create(s, cx.params, id, lot, now, basis_at);
            }
            let hard = end + MAX_EXTEND;
            Auction { lot, hard, basis_at, buyer: ZERO32, tx: ZERO32, price: 0, best_fee: Default::default() }
                .put(s, cx.params, &id)?;
            queue::add(
                s,
                queue::MARKET,
                now,
                Item { kind: END, due_time: hard + SETTLE, object_ref: id, data: vec![] },
            )?;
            Ok(())
        }
        0x1423 | 0x1424 => {
            let id = b(1);
            if chain_tx::actions::active(cx.params) && crate::handlers::beyond::fund::sale_exists(s, &id)? {
                return crate::handlers::beyond::fund::auction(s, cx, code, body);
            }
            let mut x = Auction::read(&*s, cx.params, &id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
            let o = &x.lot;
            let w = typed::get_present::<Work, _>(&*s, &keys::work(&o.work_id), "auction work")?;
            let stale = retired(cx.params, &w.birth_currency);
            let switched = o.pay_asset != cx.params.currency_asset;
            if code == 0x1424 {
                if stale || switched || now >= o.expires_ms + SETTLE || x.price == 0 {
                    if !stale && !switched && now < o.expires_ms && p != o.maker {
                        return Err(Fail::field(0x1004, 1));
                    }
                    return Ok(x.unwind(s, &id, cx.block, cx.params, cx.tx_id)?);
                }
                if now < o.expires_ms {
                    return Err(Fail::field(0x3437, 1));
                }
            } else {
                if stale {
                    return Err(Fail::field(codes::WORK_RETIRED, 1));
                }
                if switched {
                    return Err(Fail::field(codes::ORDER_CURRENCY, 1));
                }
                if now < o.start_ms || now >= o.expires_ms {
                    return Err(Fail::field(0x3437, 1));
                }
                if p == o.maker {
                    return Err(Fail::field(codes::SELF_FILL, 1));
                }
            }
            if order_bind(&*s, cx, &o.work_id, &w, o.class_index, o.serial)? != o.bind {
                return Err(Fail::field(codes::STALE_VERSION, 1));
            }
            if code == 0x1423 {
                let price = n(2);
                let min = if x.price == 0 { o.unit_price } else { x.price + (x.price / 20).max(1) };
                if price < min {
                    return Err(Fail::field(0x3438, 2));
                }
                let buyer_fee = fees::read(&*s, &a[2], 3)?;
                caps::bid(s, cx, o, price, &buyer_fee, 2, Some(&p))?;
                ownership::bid(s, cx, o, &p)?;
                let total = fees::funding(price, o.quantity, &buyer_fee).ok_or(Fail::field(0x1008, 2))?;
                if x.price == 0 && o.min_keep != 0 {
                    let ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
                    let lot = Order { unit_price: price, ..o.clone() };
                    if fees::quote(&*s, cx, &ctx, &lot, &p, o.maker_fee, buyer_fee, Some(&id), x.basis_at)?.1
                        < o.min_keep * u128::from(o.quantity)
                    {
                        return Err(Fail::field(0x343e, 2));
                    }
                }
                if money::balance(&*s, HolderKind::Address, &p, &o.pay_asset)? < total {
                    return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
                }
                x.refund(id, s, cx.params, cx.block.height)?;
                held_money::hold(s, cx.params, address, &id, &o.pay_asset, total)?;
                x.lot.expires_ms = o.expires_ms.max((now + EXTEND).min(x.hard));
                x.buyer = p;
                x.best_fee = buyer_fee;
                x.price = price;
                x.tx = *cx.tx_id;
                x.put(s, cx.params, &id)?;
            } else {
                ownership::fold(s, cx, &o.work_id, o.class_index)?;
                let mut ctx = Settle::read(&*s, &o.work_id, o.class_index)?;
                let fill =
                    Fill { order_id: id, quantity: o.quantity, limit: x.price * u128::from(o.quantity), tx_id: x.tx };
                let bid = Bid { buyer: x.buyer, fill, unit_bid: x.price, draw: ZERO32 };
                delivery(&*s, cx.params, o, &id, &ctx.class)?;
                ownership::deliver(s, cx, o, &x.buyer, o.quantity)?;
                let lot = Order { unit_price: x.price, ..o.clone() };
                let charges =
                    fees::quote(&*s, cx, &ctx, &lot, &x.buyer, o.maker_fee, x.best_fee, Some(&id), x.basis_at)?.0;
                settle_charged(s, cx.params, cx.block, &mut ctx, &id, o, &bid, o.quantity, x.price, id, charges)?;
                x.refund(id, s, cx.params, cx.block.height)?;
                ctx.write(s, &o.work_id, o.class_index)?;
                close_order(s, &o.maker)?;
                s.delete(&key(cx.params, &id)).map_err(AccessError::State)?;
            }
            Ok(())
        }
        _ => Err(shut(code)),
    }
}
// Each fill reserves its limit, as a single Rule 14 ORDER_FILL does.
// Clearing remains a block step, so all-or-nothing covers reservations.
// A child transaction ID gives each reservation its own fill escrow.
fn batch(s: &mut dyn StateWrite, cx: &Cx<'_>, best: bool, fills: &[Value], mut left: u128) -> Result<(), Fail> {
    let mut outer = chain_state::Overlay::new(&*s);
    let mut any = false;
    for (i, v) in fills.iter().enumerate() {
        let o = v.as_struct().and_then(OrderFill::from_fields).ok_or(BAD)?;
        let child = ids::object_id(cx.tx_id, i as u32, 0x1421);
        let mut one = chain_state::Overlay::new(&outer);
        let result = order_fill(&mut one, &Cx { tx_id: &child, ..*cx }, &o);
        match result {
            Err(Fail::Rule(r)) if r.code != codes::WORK_EXHAUSTED => {
                if !best {
                    return Err(rule(r.code, 2, i as u32 + 1));
                }
            }
            Err(e) => return Err(e),
            Ok(()) if o.limit > left => {
                if !best {
                    return Err(Fail::field(0x3435, 3));
                }
            }
            Ok(()) => {
                left -= o.limit;
                any = true;
                outer.absorb(one.into_diff())
            }
        }
    }
    if !any {
        return Err(rule(0x3436, 0, 0));
    }
    for (k, v) in outer.into_diff() {
        match v {
            Some(bytes) => s.set(&k, bytes),
            None => s.delete(&k),
        }
        .map_err(AccessError::State)?;
    }
    Ok(())
}
pub fn item_cost(_: &Item) -> u64 {
    100_000
}
pub fn run_item(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    if it.due_time > env.block.time_ms {
        return Err(BAD);
    }
    if it.kind == baskets::END {
        return baskets::expire(s, it, env);
    }
    if matches!(it.kind, sealed::END | sealed::BID_END) {
        return sealed::expire(s, it, env);
    }
    if it.kind == END && it.data == [1] && chain_tx::actions::active(env.params) {
        return crate::handlers::beyond::fund::auction_end(s, it, env).map_err(stop);
    }
    if !it.data.is_empty() {
        return Err(BAD);
    }
    if it.kind == sales::END {
        return sales::expire(s, it, env);
    }
    if it.kind == offers::END {
        return offers::expire(s, it, env);
    }
    if it.kind != END {
        return Err(BAD);
    }
    if let Some(x) = Auction::read(&*s, env.params, &it.object_ref)? {
        if x.hard + SETTLE != it.due_time {
            return Err(BAD);
        }
        x.unwind(s, &it.object_ref, &env.block, env.params, &ZERO32)?;
    }
    Ok(())
}

/// Release only a lock that covers the exact target. A matching offer
/// holds the buyer's money, so it is never a lock on a seller's unit.
pub(in crate::handlers) fn court_strip(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    i: chain_tx::nft_rights::Item,
    from: &B32,
    id: &B32,
) -> Result<(), Fail> {
    let check = |lot: &Order| -> Result<(), Fail> {
        if lot.side != side::SELL
            || lot.maker != *from
            || lot.work_id != i.work
            || lot.class_index != i.class
            || lot.serial != i.serial
        {
            return Err(Fail::field(0x1002, 0));
        }
        Ok(())
    };
    let k = keys::order(id);
    if records::exists(s, &k)? {
        let lot = typed::get::<Order, _>(s, &k)?;
        check(&lot)?;
        release(s, id, &lot, cx.block.time_ms, cx.tx_id, true)?;
    } else if let Some(a) = Auction::read(s, cx.params, id)? {
        check(&a.lot)?;
        a.unwind(s, id, cx.block, cx.params, cx.tx_id)?;
    } else if !sealed::court_strip(s, cx, id, check)? {
        baskets::court_strip(s, cx, i, from, id)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    mod catalogue;
    use crate::handlers::testkit::{NO_ORDINAL, NO_TDH};
    use chain_state::State;
    use chain_tx::{hash::address_word, header::TxHeader, rules::Rules};
    use Value::{Struct as S, Uint as N};
    const W: B32 = [42; 32];
    fn word(i: u8) -> B32 {
        address_word(&[i; 20])
    }
    fn fee() -> Value {
        S(vec![Value::b32(&ZERO32), N(0), N(0)])
    }
    fn preview() -> Params {
        let mut r = Rules::market_preview(ZERO32);
        r.version = 19;
        r.ops.push((0x1420, 1));
        Params::new(r)
    }
    fn cx_with<T>(i: u8, tx: u8, time_ms: u64, f: impl FnOnce(&Cx<'_>) -> T) -> T {
        cx_on(&preview(), i, tx, time_ms, f)
    }
    fn cx_on<T>(params: &Params, i: u8, tx: u8, time_ms: u64, f: impl FnOnce(&Cx<'_>) -> T) -> T {
        f(&Cx {
            header: &TxHeader { key_type: 1, key_id: word(i), rule_version: params.version, ..Default::default() },
            tx_id: &[tx; 32],
            signer: &Signer::PreIdentity { address: [i; 20] },
            block: &Block { height: 2, time_ms },
            params,
            tdh: &NO_TDH,
            rosters: &crate::consensus::NoRosters,
            meter: &crate::meter::Meter::unlimited(),
            fee: None,
            entry_ordinal: &NO_ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        })
    }
    fn open() -> (State, B32, B32) {
        listing(1, 900_000)
    }
    fn listing(kind: u128, end: u128) -> (State, B32, B32) {
        listing_with_keep(kind, end, 0)
    }
    fn listing_with_keep(kind: u128, end: u128, keep: u128) -> (State, B32, B32) {
        listing_on(&preview(), kind, end, keep)
    }
    fn listing_on(p: &Params, kind: u128, end: u128, keep: u128) -> (State, B32, B32) {
        let mut s = State::new();
        let cur = cx_on(p, 1, 10, 100, |cx| {
            let cur = cx.params.currency_asset;
            let w = Work { birth_currency: cur, status: Work::OPEN, ..Default::default() };
            let c = NftClass {
                binding: no::binding::FREE,
                numbering: no::numbering::NONE,
                resale: Resale { base: no::resale_base::PRICE, rate_bps: 1000, ..Default::default() },
                ..Default::default()
            };
            typed::put(&mut s, &keys::work(&W), &w).unwrap();
            typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
            let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(5), bps: 10_000 };
            typed::put(&mut s, &keys::split(&W, split::RESALE), &Split { shares: vec![share] }).unwrap();
            let mut h = Holder::read(&s, &W, 1, &w, &word(1)).unwrap();
            h.acquire(2, 1, 1).unwrap();
            h.write(&mut s, &W, 1, &w).unwrap();
            for i in 2..=3 {
                money::credit_unbound(&mut s, &[i; 20], &cur, 1000, 1).unwrap()
            }
            run(
                &mut s,
                cx,
                0x1422,
                &S(vec![
                    N(kind),
                    Value::b32(&W),
                    N(1),
                    N(0),
                    N(2),
                    N(100),
                    Value::b32(&cur),
                    N(0),
                    N(end),
                    fee(),
                    Value::b32(&work_bind(&W, &w)),
                    N(keep),
                ]),
            )
            .unwrap();
            cur
        });
        (s, ids::object_id(&[10; 32], 0, if kind == 1 { 0x1721 } else { 0x1725 }), cur)
    }
    fn bid(s: &mut State, id: &B32, i: u8, price: u128) -> Result<(), Fail> {
        cx_with(i, i + 10, 700_000, |cx| run(s, cx, 0x1423, &S(vec![Value::b32(id), N(price), fee()])))
    }

    #[test]
    fn auction_fees_are_reserved_twice_but_pay_only_the_actual_increment() {
        let (mut s, id, cur) = open();
        let pr = crate::typed::Principal { kind: 1, status: crate::typed::Principal::ACTIVE, ..Default::default() };
        typed::put(&mut s, &keys::principal(&[61; 32]), &pr).unwrap();
        let offer = |s: &mut State, i, p, flat| {
            cx_with(i, i + 10, 700_000, |cx| {
                run(s, cx, 0x1423, &S(vec![Value::b32(&id), N(p), S(vec![Value::b32(&[61; 32]), N(0), N(flat)])]))
            })
        };
        assert_eq!(offer(&mut s, 2, 100, market_ext::MAX), Err(Fail::field(0x1008, 2)));
        offer(&mut s, 2, 100, 10).unwrap();
        assert_eq!(held_money::held(&s, &id, &cur), Ok(240));
        offer(&mut s, 3, 110, 20).unwrap();
        assert_eq!(held_money::held(&s, &id, &cur), Ok(300));
        assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(1000));
        cx_with(4, 14, 1_300_000, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&id)]))).unwrap();
        assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
        assert_eq!(money::balance(&s, HolderKind::Principal, &[61; 32], &cur), Ok(40));
        for (i, v) in [(1, 198), (3, 736), (5, 26)] {
            assert_eq!(money::balance(&s, HolderKind::Address, &word(i), &cur), Ok(v));
        }
    }

    #[test]
    fn sealed_opening_binds_the_fee_and_pays_the_merged_recipient() {
        use crate::typed::Principal;
        use chain_tx::market_ops::Fee;
        let end = sealed::DAY + 100;
        let (mut s, id, cur) = listing(3, end.into());
        let f = Fee { recipient: [61; 32], bps: 0, flat: 10 };
        let salt = [4; 32];
        let digest = sealed::opening(&id, &word(2), 120, &f, &salt);
        cx_with(2, 32, 500, |cx| run(&mut s, cx, 0x1428, &S(vec![Value::b32(&id), Value::b32(&digest), N(500)])))
            .unwrap();
        let reveal = |s: &mut State, f: Fee| {
            cx_with(2, 40, end, |cx| {
                run(
                    s,
                    cx,
                    0x1429,
                    &S(vec![Value::b32(&id), Value::b32(&word(2)), N(120), S(f.to_fields()), Value::b32(&salt)]),
                )
            })
        };
        assert_eq!(reveal(&mut s, Fee::default()), Err(Fail::field(0x3442, 5)));
        assert_eq!(reveal(&mut s, f), Err(Fail::field(0x100f, 4)));
        typed::put(
            &mut s,
            &keys::principal(&[61; 32]),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::MERGED,
                merged_into: [62; 32],
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::principal(&[62; 32]),
            &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
        )
        .unwrap();
        reveal(&mut s, f).unwrap();
        cx_with(8, 49, end + sealed::DAY, |cx| run(&mut s, cx, 0x142a, &S(vec![Value::b32(&id), Value::List(vec![])])))
            .unwrap();
        assert_eq!(money::balance(&s, HolderKind::Principal, &[62; 32], &cur), Ok(20));
        for (i, v) in [(1, 216), (2, 738), (5, 26)] {
            assert_eq!(money::balance(&s, HolderKind::Address, &word(i), &cur), Ok(v));
        }
    }

    #[test]
    fn pooled_bid_uses_its_own_basis_and_only_release_blends_it_back() {
        for sell in [false, true] {
            let (mut s, id, cur) = open();
            let hk = keys::holding(&W, 1, &word(1));
            let w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            let mut h = Holder::read(&s, &W, 1, &w, &word(1)).unwrap();
            assert_eq!(h.holding.lots_out, 2);
            h.acquire(2, 200, 99).unwrap();
            assert_eq!(h.holding.avg_basis, 99);
            h.write(&mut s, &W, 1, &w).unwrap();
            if sell {
                let ck = keys::nft_class(&W, 1);
                let mut class = typed::get::<NftClass, _>(&s, &ck).unwrap();
                class.resale.base = no::resale_base::GAIN;
                typed::put(&mut s, &ck, &class).unwrap();
                bid(&mut s, &id, 2, 110).unwrap();
            }
            cx_with(1, 14, 1_300_000, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&id)]))).unwrap();
            let after = typed::get::<crate::typed::Holding, _>(&s, &hk).unwrap();
            assert_eq!((after.locked, after.lots_out), (0, 0));
            assert_eq!((after.quantity, after.avg_basis), if sell { (2, 99) } else { (4, 50) });
            assert_eq!(money::balance(&s, HolderKind::Address, &word(5), &cur), Ok(if sell { 21 } else { 0 }));
        }
    }

    #[test]
    fn extended_auction_refunds_then_splits_and_delivers_once() {
        let (mut s, id, cur) = open();
        let bal = |s: &State, i| money::balance(s, HolderKind::Address, &word(i), &cur).unwrap();
        assert_eq!(bid(&mut s, &id, 1, 100), Err(Fail::field(codes::SELF_FILL, 1)));
        assert_eq!(bid(&mut s, &id, 2, 99), Err(Fail::field(0x3438, 2)));
        bid(&mut s, &id, 2, 100).unwrap();
        assert_eq!(bal(&s, 2), 800);
        assert_eq!(bid(&mut s, &id, 3, 104), Err(Fail::field(0x3438, 2)));
        bid(&mut s, &id, 3, 110).unwrap();
        assert_eq!((bal(&s, 2), bal(&s, 3)), (1000, 780));
        let close = |s: &mut State, t| cx_with(4, 14, t, |cx| run(s, cx, 0x1424, &S(vec![Value::b32(&id)])));
        assert_eq!(close(&mut s, 900_000), Err(Fail::field(0x3437, 1)));
        close(&mut s, 1_300_000).unwrap();
        assert_eq!((bal(&s, 1), bal(&s, 5)), (198, 22));
        assert_eq!(typed::get::<crate::typed::Holding, _>(&s, &keys::holding(&W, 1, &word(3))).unwrap().quantity, 2);
        assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
        assert_eq!(close(&mut s, 1_300_001), Err(Fail::field(codes::NOT_FOUND, 1)));
    }
    #[test]
    fn expired_auction_unlocks_and_refunds_only_when_due() {
        let (mut s, id, cur) = open();
        bid(&mut s, &id, 2, 100).unwrap();
        let due_time = 900_000 + MAX_EXTEND + SETTLE;
        let it = Item { kind: END, due_time, object_ref: id, data: vec![] };
        let expire = |s: &mut State, t| {
            cx_with(4, 15, t, |cx| {
                run_item(s, &it, &Env { block: *cx.block, params: cx.params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL })
            })
        };
        assert!(expire(&mut s, due_time - 1).is_err());
        expire(&mut s, due_time).unwrap();
        expire(&mut s, due_time).unwrap();
        assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(1000));
        assert_eq!(typed::get::<crate::typed::Holding, _>(&s, &keys::holding(&W, 1, &word(1))).unwrap().locked, 0);
    }
    #[test]
    fn cancellation_requires_maker_and_current_counter() {
        let mut s = State::new();
        let id = [1; 32];
        typed::put(&mut s, &keys::order(&id), &Order { maker: word(1), side: side::SELL, ..Default::default() })
            .unwrap();
        let cancel = |s: &mut State, i| cx_with(i, 2, 2, |cx| run(s, cx, 0x1420, &S(vec![Value::b32(&word(1)), N(0)])));
        assert_eq!(cancel(&mut s, 2), Err(Fail::field(0x1004, 1)));
        cancel(&mut s, 1).unwrap();
        assert_eq!(cancel(&mut s, 1), Err(Fail::field(0x1001, 2)));
        assert_eq!(
            cx_with(2, 3, 3, |cx| order_fill(
                &mut s,
                cx,
                &OrderFill { order_ref: id, quantity: 1, limit: 100, ..Default::default() }
            )),
            Err(Fail::field(0x3430, 1))
        );
    }

    #[test]
    fn matching_by_serial_and_sale_count_reserves_full_price_and_refunds_remainder() {
        for charged in [false, true] {
            let mut s = State::new();
            let f = |amount| if charged { S(vec![Value::b32(&[61; 32]), N(0), N(amount)]) } else { fee() };
            let pr = crate::typed::Principal { kind: 1, status: crate::typed::Principal::ACTIVE, ..Default::default() };
            typed::put(&mut s, &keys::principal(&[61; 32]), &pr).unwrap();
            let cur = cx_with(2, 22, 10, |cx| {
                let cur = cx.params.currency_asset;
                let w = Work {
                    birth_currency: cur,
                    status: Work::OPEN,
                    mutability: no::mutability::FROZEN,
                    ..Default::default()
                };
                let c =
                    NftClass { binding: no::binding::FREE, numbering: no::numbering::AT_MINT, ..Default::default() };
                typed::put(&mut s, &keys::work(&W), &w).unwrap();
                typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
                let mut h = Holder::read(&s, &W, 1, &w, &word(1)).unwrap();
                h.acquire(3, 1, 1).unwrap();
                h.write(&mut s, &W, 1, &w).unwrap();
                for serial in 1..=3 {
                    typed::put(
                        &mut s,
                        &keys::unit(&W, 1, serial),
                        &Unit {
                            holder: word(1),
                            status: Unit::HELD,
                            holder_count: 1,
                            sale_count: if serial == 3 { 1 } else { 0 },
                            acquired_ms: 1,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                }
                money::credit_unbound(&mut s, &[2; 20], &cur, 1000, 1).unwrap();
                let clauses = Value::List(vec![S(vec![N(1), N(0), N(2), N(3)]), S(vec![N(3), N(0), N(0), N(0)])]);
                run(
                    &mut s,
                    cx,
                    0x142d,
                    &S(vec![
                        Value::b32(&W),
                        N(1),
                        N(2),
                        N(100),
                        Value::b32(&cur),
                        N(1_000_000),
                        Value::b32(&ZERO32),
                        f(5),
                        Value::b32(&work_bind(&W, &w)),
                        clauses,
                    ]),
                )
                .unwrap();
                cur
            });
            let id = ids::object_id(&[22; 32], 0, 0x1728);
            assert_eq!(held_money::held(&s, &id, &cur), Ok(if charged { 220 } else { 200 }));
            let fill = |s: &mut State, serial, limit| {
                cx_with(1, 23, 20, |cx| run(s, cx, 0x142e, &S(vec![Value::b32(&id), N(serial), N(limit), f(200)])))
            };
            for serial in [1, 3] {
                assert_eq!(fill(&mut s, serial, 0), Err(Fail::field(0x3445, 2)))
            }
            assert_eq!(fill(&mut s, 2, 101), Err(Fail::field(0x3435, 3)));
            if charged {
                assert_eq!(fill(&mut s, 2, 1), Err(Fail::field(0x3435, 3)));
            }
            fill(&mut s, 2, if charged { 0 } else { 100 }).unwrap();
            assert_eq!(typed::get::<Unit, _>(&s, &keys::unit(&W, 1, 2)).unwrap().holder, word(2));
            assert_eq!(held_money::held(&s, &id, &cur), Ok(if charged { 115 } else { 100 }));
            let cancel = |s: &mut State, i| {
                cx_with(i, 24, 25, |cx| run(s, cx, 0x142f, &S(vec![Value::List(vec![S(vec![N(2), Value::b32(&id)])])])))
            };
            assert_eq!(cancel(&mut s, 1), Err(rule(0x1004, 1, 1)));
            cancel(&mut s, 2).unwrap();
            assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
            assert_eq!(money::balance(&s, HolderKind::Address, &word(1), &cur), Ok(if charged { 0 } else { 100 }));
            assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(if charged { 895 } else { 900 }));
            assert_eq!(money::balance(&s, HolderKind::Principal, &[61; 32], &cur), Ok(if charged { 105 } else { 0 }));
        }
    }

    #[test]
    fn sealed_ties_follow_commit_order_and_losing_or_unopened_money_returns() {
        let end = sealed::DAY + 100;
        let (mut s, id, cur) = listing(3, end.into());
        money::credit_unbound(&mut s, &[4; 20], &cur, 1000, 1).unwrap();
        let bal = |s: &State, i| money::balance(s, HolderKind::Address, &word(i), &cur).unwrap();
        let commit = |s: &mut State, i| {
            cx_with(i, 30 + i, 500, |cx| {
                run(
                    s,
                    cx,
                    0x1428,
                    &S(vec![
                        Value::b32(&id),
                        Value::b32(&sealed::opening(&id, &word(i), 120, &Default::default(), &[i; 32])),
                        N(500),
                    ]),
                )
            })
        };
        for i in 2..=4 {
            commit(&mut s, i).unwrap();
            assert_eq!(bal(&s, i), 500)
        }
        assert_eq!(commit(&mut s, 2), Err(Fail::field(0x3444, 1)));
        let reveal = |s: &mut State, i, salt, t| {
            cx_with(8, 40 + i, t, |cx| {
                run(
                    s,
                    cx,
                    0x1429,
                    &S(vec![Value::b32(&id), Value::b32(&word(i)), N(120), fee(), Value::b32(&[salt; 32])]),
                )
            })
        };
        assert_eq!(reveal(&mut s, 3, 3, end - 1), Err(Fail::field(0x3441, 1)));
        assert_eq!(reveal(&mut s, 3, 1, end), Err(Fail::field(0x3442, 5)));
        reveal(&mut s, 3, 3, end).unwrap();
        reveal(&mut s, 2, 2, end + 1).unwrap();
        assert_eq!(bal(&s, 3), 1000);
        let close = |s: &mut State, t| {
            cx_with(8, 49, t, |cx| {
                run(s, cx, 0x142a, &S(vec![Value::b32(&id), Value::List(vec![Value::b32(&word(4))])]))
            })
        };
        assert_eq!(close(&mut s, end + 2), Err(Fail::field(0x3441, 1)));
        close(&mut s, end + sealed::DAY).unwrap();
        assert_eq!((bal(&s, 2), bal(&s, 4), bal(&s, 1), bal(&s, 5)), (760, 1000, 216, 24));
        for seq in 0..3 {
            assert_eq!(held_money::held(&s, &ids::derived_id(&id, seq, 0x1726), &cur), Ok(0))
        }
    }

    #[test]
    fn batch_rolls_back_or_skips_and_reserves_only_successful_limits() {
        let (mut s, id, cur) = open();
        cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&id)]))).unwrap();
        let w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
        cx_with(1, 51, 210, |cx| {
            order_create(
                &mut s,
                cx,
                &OrderCreate {
                    side: side::SELL,
                    work_id: W,
                    class_index: 1,
                    quantity: 2,
                    unit_price: 100,
                    end_unit_price: 100,
                    pay_asset: cur,
                    expires_ms: 999_000,
                    bind: work_bind(&W, &w),
                    ..Default::default()
                },
            )
        })
        .unwrap();
        let order_ref = ids::object_id(&[51; 32], 0, keys::family::ORDER);
        let one = |id| S(OrderFill { order_ref: id, quantity: 1, limit: 100, ..Default::default() }.to_fields());
        let call = |s: &mut State, mode, max, other| {
            cx_with(2, 52, 220, |cx| {
                run(s, cx, 0x1421, &S(vec![N(mode), Value::List(vec![one(order_ref), one(other)]), N(max)]))
            })
        };
        assert_eq!(call(&mut s, 1, 200, [9; 32]), Err(rule(codes::NOT_FOUND, 2, 2)));
        assert_eq!(call(&mut s, 1, 99, [9; 32]), Err(Fail::field(0x3435, 3)));
        assert_eq!(call(&mut s, 2, 99, [9; 32]), Err(rule(0x3436, 0, 0)));
        assert_eq!(call(&mut s, 2, 200, order_ref), Err(rule(0x10d, 2, 2)));
        assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(1000));
        call(&mut s, 2, 100, [9; 32]).unwrap();
        assert_eq!(money::balance(&s, HolderKind::Address, &word(2), &cur), Ok(900));
        cx_with(2, 53, 230, |cx| clear(&mut s, cx.params, cx.block, &ZERO32)).unwrap();
        assert_eq!(typed::get::<crate::typed::Holding, _>(&s, &keys::holding(&W, 1, &word(2))).unwrap().quantity, 1);
    }

    #[test]
    fn royalty_cannot_increase_and_only_another_wallet_can_cancel_before_maturity() {
        use crate::typed::{Covenant, Power};
        use chain_tx::content_ops::{object_kind, slot, PowerCancel, HOLDER_PATH};
        let (mut s, _, _) = open();
        let mut w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
        let p = [33; 32];
        w.creators = vec![p];
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        let power = Power {
            power: no::power::ROYALTY,
            holder: no::holder::CREATOR,
            rule: no::rule::PRIMARY,
            ..Default::default()
        };
        typed::put(&mut s, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
        let act = |s: &mut State, i, t, rate| {
            cx_with(i, 99, t, |cx| {
                let cx = Cx {
                    header: &TxHeader { principal: p, ..cx.header.clone() },
                    signer: &Signer::Wallet { address: [i; 20] },
                    ..*cx
                };
                if rate == 0 {
                    return cancel_resale(
                        s,
                        &cx,
                        &PowerCancel {
                            object_id: W,
                            object_kind: object_kind::WORK,
                            slot: slot::RESALE,
                            index: 1,
                            creator: HOLDER_PATH,
                        },
                    );
                }
                run(
                    s,
                    &cx,
                    0x1427,
                    &S(vec![
                        Value::b32(&W),
                        N(1),
                        S(no::ResaleTerms { base: 1, rate_bps: rate, ..Default::default() }.to_fields()),
                    ]),
                )
            })
        };
        assert_eq!(act(&mut s, 1, 110, 1100), Err(Fail::field(0x343a, 3)));
        act(&mut s, 1, 120, 500).unwrap();
        assert_eq!(act(&mut s, 1, 121, 0), Err(Fail::field(codes::CANCEL_SAME_WALLET, 0)));
        act(&mut s, 2, 122, 0).unwrap();
        act(&mut s, 1, 123, 600).unwrap();
        let c = typed::get::<NftClass, _>(&s, &keys::nft_class(&W, 1)).unwrap();
        assert_eq!(right(&c, 122 + sealed::DAY, 1, 100, 0), Ok(10));
        assert_eq!(right(&c, 123 + sealed::DAY, 1, 100, 0), Ok(6));
        assert_eq!(act(&mut s, 2, 123 + sealed::DAY, 0), Err(Fail::field(codes::ACT_NOT_PENDING, 4)));
    }

    #[test]
    fn basket_fees_follow_each_unit_and_return_the_unused_reserve() {
        use crate::typed::Principal;
        for primary in [false, true] {
            let (mut s, old, cur) = open();
            cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&old)]))).unwrap();
            let w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            let ck = keys::nft_class(&W, 1);
            let mut c = typed::get::<NftClass, _>(&s, &ck).unwrap();
            c.numbering = no::numbering::AT_MINT;
            typed::put(&mut s, &ck, &c).unwrap();
            let mut h = Holder::read(&s, &W, 1, &w, &word(1)).unwrap();
            h.acquire(1, 1, 1).unwrap();
            h.write(&mut s, &W, 1, &w).unwrap();
            money::credit_unbound(&mut s, &[2; 20], &cur, 2210, 1).unwrap();
            let share = |i, bps| no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(i), bps };
            typed::put(
                &mut s,
                &keys::split(&W, split::PRIMARY),
                &Split { shares: vec![share(1, 6000), share(5, 4000)] },
            )
            .unwrap();
            let mut root = Abi::tagged("6529.NftLotBind.v1");
            for sn in 1..=3 {
                let u = Unit {
                    holder: word(1),
                    status: Unit::HELD,
                    holder_count: 1,
                    acquired_ms: 1,
                    flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
                    ..Default::default()
                };
                typed::put(&mut s, &keys::unit(&W, 1, sn), &u).unwrap();
                root = root.bytes32(&unit_bind(&work_bind(&W, &w), 1, sn, &u));
            }
            let empty = || Value::List(vec![]);
            let f = |i, r, a| S(vec![Value::b32(&[i; 32]), N(r), N(a)]);
            let create = S(vec![
                N(2),
                Value::b32(&W),
                N(1),
                Value::List(vec![N(1), N(2), N(3)]),
                N(3),
                N(1000),
                Value::b32(&cur),
                empty(),
                N(900_000),
                Value::b32(&ZERO32),
                f(61, 250, 10),
                Value::b32(&root.hash()),
                N(0),
            ]);
            let make = |s: &mut State| cx_with(2, 53, 210, |cx| run(s, cx, 0x142b, &create));
            assert_eq!(make(&mut s), Err(Fail::field(0x100f, 11)));
            for (i, kind, status) in [
                (61, Principal::PERSON, Principal::ACTIVE),
                (62, Principal::SHARED, Principal::HELD),
                (63, Principal::PERSON, Principal::ACTIVE),
            ] {
                typed::put(&mut s, &keys::principal(&[i; 32]), &Principal { kind, status, ..Default::default() })
                    .unwrap();
            }
            make(&mut s).unwrap();
            let id = ids::object_id(&[53; 32], 0, 0x1727);
            let mut pr = typed::get::<Principal, _>(&s, &keys::principal(&[61; 32])).unwrap();
            pr.merged_into = [63; 32];
            pr.status = Principal::MERGED;
            typed::put(&mut s, &keys::principal(&[61; 32]), &pr).unwrap();
            let fill = |s: &mut State, limit, recipient| {
                cx_with(1, 54, 220, |cx| {
                    run(
                        s,
                        cx,
                        0x142c,
                        &S(vec![Value::b32(&id), empty(), empty(), empty(), N(limit), f(recipient, 500, 20)]),
                    )
                })
            };
            let (seller, split, refund) = if primary { (1590, 1242, 63) } else { (2490, 309, 96) };
            assert_eq!(fill(&mut s, seller, 61), Err(Fail::field(0x100f, 6)));
            assert_eq!(fill(&mut s, seller + 1, 62), Err(Fail::field(0x3435, 5)));
            assert_eq!(held_money::held(&s, &id, &cur), Ok(3210));
            fill(&mut s, seller, 62).unwrap();
            assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
            for (i, amount) in [(1, seller), (2, refund), (5, split)] {
                assert_eq!(money::balance(&s, HolderKind::Address, &word(i), &cur), Ok(amount));
            }
            for (i, amount) in [(61, 0), (62, 210), (63, 105)] {
                assert_eq!(money::balance(&s, HolderKind::Principal, &[i; 32], &cur), Ok(amount));
            }
            assert_eq!(seller + split + refund + 210 + 105, 3210);
        }
    }

    #[test]
    fn fallback_swap_preserves_basis_and_reverts_both_deliveries_on_failure() {
        let (mut s, old, cur) = open();
        cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&old)]))).unwrap();
        money::credit_unbound(&mut s, &[1; 20], &cur, 4, 1).unwrap();
        let work = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
        for (ci, amount) in [(1, 5), (2, 4)] {
            let c = NftClass {
                binding: no::binding::FREE,
                numbering: no::numbering::NONE,
                gift_rule: no::gift::FALLBACK,
                gift_fee: amount,
                ..Default::default()
            };
            typed::put(&mut s, &keys::nft_class(&W, ci), &c).unwrap();
        }
        let mut h = Holder::read(&s, &W, 2, &work, &word(2)).unwrap();
        h.acquire(1, 100, 70).unwrap();
        h.write(&mut s, &W, 2, &work).unwrap();
        let wb = work_bind(&W, &work);
        let bind = Abi::tagged("6529.NftLotBind.v1").bytes32(&wb).bytes32(&wb).hash();
        let empty = || Value::List(vec![]);
        let extra = S(vec![Value::b32(&W), N(2), N(0), N(1), N(70)]);
        let create = S(vec![
            N(1),
            Value::b32(&W),
            N(1),
            empty(),
            N(1),
            N(0),
            Value::b32(&cur),
            Value::List(vec![extra]),
            N(900_000),
            Value::b32(&ZERO32),
            fee(),
            Value::b32(&bind),
            N(0),
        ]);
        cx_with(1, 53, 210, |cx| run(&mut s, cx, 0x142b, &create)).unwrap();
        let id = ids::object_id(&[53; 32], 0, 0x1727);
        let fill = |s: &mut State, floor| {
            cx_with(2, 54, 220, |cx| {
                run(
                    s,
                    cx,
                    0x142c,
                    &S(vec![Value::b32(&id), empty(), empty(), Value::List(vec![N(floor)]), N(0), fee()]),
                )
            })
        };
        let holding =
            |s: &State, ci, i| typed::get::<crate::typed::Holding, _>(s, &keys::holding(&W, ci, &word(i))).unwrap();
        let bal = |s: &State, i| money::balance(s, HolderKind::Address, &word(i), &cur).unwrap();
        assert_eq!(fill(&mut s, 2), Err(rule(0x3446, 4, 1)));
        let mut h = holding(&s, 2, 2);
        h.avg_basis = 69;
        typed::put(&mut s, &keys::holding(&W, 2, &word(2)), &h).unwrap();
        let roots = s.roots();
        assert_eq!(fill(&mut s, 1), Err(Fail::field(0x3446, 1)));
        assert_eq!(s.roots(), roots);
        assert_eq!(held_money::held(&s, &id, &cur), Ok(4));
        assert_eq!(holding(&s, 1, 1).locked, 1);
        assert_eq!(bal(&s, 2), 1000);
        assert_eq!(bal(&s, 5), 0);
        h.avg_basis = 70;
        typed::put(&mut s, &keys::holding(&W, 2, &word(2)), &h).unwrap();
        fill(&mut s, 1).unwrap();
        assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
        assert_eq!(holding(&s, 1, 1).locked, 0);
        assert_eq!(holding(&s, 2, 1).avg_basis, 70);
        assert_eq!(holding(&s, 1, 2).avg_basis, 1);
        assert_eq!(bal(&s, 2), 995);
        assert_eq!(bal(&s, 5), 9);
        assert_eq!(fill(&mut s, 1), Err(Fail::field(codes::NOT_FOUND, 1)));
    }

    #[test]
    fn funded_basket_locks_named_extra_then_fills_or_cancels() {
        for cancel in [false, true] {
            let (mut s, old, cur) = open();
            cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&old)]))).unwrap();
            let work = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            let c = NftClass {
                binding: no::binding::FREE,
                numbering: no::numbering::AT_MINT,
                gift_rule: no::gift::FALLBACK,
                gift_fee: 4,
                ..Default::default()
            };
            typed::put(&mut s, &keys::nft_class(&W, 2), &c).unwrap();
            let uk = keys::unit(&W, 2, 1);
            let mut h = Holder::read(&s, &W, 2, &work, &word(2)).unwrap();
            h.acquire(1, 100, 70).unwrap();
            h.write(&mut s, &W, 2, &work).unwrap();
            let u = Unit {
                holder: word(2),
                status: Unit::HELD,
                holder_count: 1,
                acquired_ms: 100,
                basis: 70,
                ..Default::default()
            };
            typed::put(&mut s, &uk, &u).unwrap();
            let wb = work_bind(&W, &work);
            let bind = Abi::tagged("6529.NftLotBind.v1").bytes32(&wb).bytes32(&unit_bind(&wb, 2, 1, &u)).hash();
            let empty = || Value::List(vec![]);
            let extra = S(vec![Value::b32(&W), N(2), N(1), N(1), N(0)]);
            let create = S(vec![
                N(2),
                Value::b32(&W),
                N(1),
                empty(),
                N(1),
                N(100),
                Value::b32(&cur),
                Value::List(vec![extra]),
                N(900_000),
                Value::b32(&ZERO32),
                fee(),
                Value::b32(&bind),
                N(0),
            ]);
            cx_with(2, 53, 210, |cx| run(&mut s, cx, 0x142b, &create)).unwrap();
            let id = ids::object_id(&[53; 32], 0, 0x1727);
            let unit = |s: &State| typed::get::<Unit, _>(s, &uk).unwrap();
            assert_eq!(unit(&s).lock_ref, id);
            assert_eq!(held_money::held(&s, &id, &cur), Ok(100));
            if cancel {
                cx_with(2, 54, 220, |cx| {
                    run(&mut s, cx, 0x142f, &S(vec![Value::List(vec![S(vec![N(1), Value::b32(&id)])])]))
                })
                .unwrap();
            } else {
                let take = |s: &mut State, floor| {
                    cx_with(1, 54, 220, |cx| {
                        run(
                            s,
                            cx,
                            0x142c,
                            &S(vec![Value::b32(&id), empty(), empty(), Value::List(vec![N(floor)]), N(90), fee()]),
                        )
                    })
                };
                let roots = s.roots();
                assert_eq!(take(&mut s, 71), Err(rule(0x3446, 4, 1)));
                assert_eq!(s.roots(), roots);
                take(&mut s, 70).unwrap();
            }
            let after = unit(&s);
            assert_eq!((after.lock_ref, after.holder, after.basis), (ZERO32, word(if cancel { 2 } else { 1 }), 70));
            assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
            let bal = |i| money::balance(&s, HolderKind::Address, &word(i), &cur).unwrap();
            assert_eq!((bal(1), bal(2), bal(5)), if cancel { (0, 1000, 0) } else { (86, 900, 14) });
        }
    }

    #[test]
    fn funded_basket_reports_the_field_that_names_the_delivery() {
        for (pooled, any) in [(true, false), (false, false), (false, true)] {
            let (mut s, old, cur) = open();
            cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&old)]))).unwrap();
            let mut w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            w.mutability = no::mutability::FROZEN;
            typed::put(&mut s, &keys::work(&W), &w).unwrap();
            let wb = work_bind(&W, &w);
            let mut bind = Abi::tagged("6529.NftLotBind.v1");
            if pooled || any {
                bind = bind.bytes32(&wb);
            }
            let unit =
                Unit { holder: word(1), status: Unit::HELD, holder_count: 1, acquired_ms: 1, ..Default::default() };
            if !pooled {
                let ck = keys::nft_class(&W, 1);
                let mut c = typed::get::<NftClass, _>(&s, &ck).unwrap();
                c.numbering = no::numbering::AT_MINT;
                typed::put(&mut s, &ck, &c).unwrap();
                for sn in 1..=2 {
                    typed::put(&mut s, &keys::unit(&W, 1, sn), &unit).unwrap();
                    if !any {
                        bind = bind.bytes32(&unit_bind(&wb, 1, sn, &unit));
                    }
                }
            }
            let serials = |named| Value::List(if named { vec![N(1), N(2)] } else { vec![] });
            let create = S(vec![
                N(2),
                Value::b32(&W),
                N(1),
                serials(!pooled && !any),
                N(2),
                N(100),
                Value::b32(&cur),
                Value::List(vec![]),
                N(900_000),
                Value::b32(&ZERO32),
                fee(),
                Value::b32(&bind.hash()),
                N(0),
            ]);
            cx_with(2, 53, 210, |cx| run(&mut s, cx, 0x142b, &create)).unwrap();
            let id = ids::object_id(&[53; 32], 0, 0x1727);
            let fill = |s: &mut State| {
                cx_with(1, 54, 220, |cx| {
                    run(
                        s,
                        cx,
                        0x142c,
                        &S(vec![
                            Value::b32(&id),
                            serials(any),
                            Value::List(vec![]),
                            Value::List(vec![]),
                            N(180),
                            fee(),
                        ]),
                    )
                })
            };
            let key = keys::unit(&W, 1, 2);
            let hk = keys::holding(&W, 1, &word(1));
            let h = typed::get::<typed::Holding, _>(&s, &hk).unwrap();
            let expected = if pooled {
                typed::put(&mut s, &hk, &typed::Holding { granted: 1, ..h.clone() }).unwrap();
                Fail::field(codes::INSUFFICIENT_HOLDING, 1)
            } else {
                typed::put(&mut s, &key, &Unit { status: Unit::PENDING, ..unit.clone() }).unwrap();
                if any {
                    rule(codes::UNIT_STATE, 2, 2)
                } else {
                    Fail::field(codes::UNIT_STATE, 1)
                }
            };
            let before = s.roots();
            assert_eq!(fill(&mut s), Err(expected));
            assert_eq!(s.roots(), before);
            assert_eq!(held_money::held(&s, &id, &cur), Ok(200));
            if pooled {
                typed::put(&mut s, &hk, &h).unwrap()
            } else {
                typed::put(&mut s, &key, &unit).unwrap()
            }
            fill(&mut s).unwrap();
            assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
            assert_eq!(money::balance(&s, HolderKind::Address, &word(1), &cur), Ok(180));
        }
    }
    #[test]
    fn priced_baskets_lock_or_fund_every_named_unit_and_recheck_the_bind() {
        for buy in [false, true] {
            let (mut s, old, cur) = open();
            cx_with(1, 50, 200, |cx| run(&mut s, cx, 0x1424, &S(vec![Value::b32(&old)]))).unwrap();
            let w = typed::get::<Work, _>(&s, &keys::work(&W)).unwrap();
            let ck = keys::nft_class(&W, 1);
            let mut c = typed::get::<NftClass, _>(&s, &ck).unwrap();
            c.numbering = no::numbering::AT_MINT;
            typed::put(&mut s, &ck, &c).unwrap();
            let mut root = Abi::tagged("6529.NftLotBind.v1");
            for serial in 1..=2 {
                let u =
                    Unit { holder: word(1), status: Unit::HELD, holder_count: 1, acquired_ms: 1, ..Default::default() };
                typed::put(&mut s, &keys::unit(&W, 1, serial), &u).unwrap();
                root = root.bytes32(&unit_bind(&work_bind(&W, &w), 1, serial, &u));
            }
            let maker = if buy { 2 } else { 1 };
            let empty = || Value::List(vec![]);
            let create = S(vec![
                N(maker as u128),
                Value::b32(&W),
                N(1),
                Value::List(vec![N(1), N(2)]),
                N(2),
                N(100),
                Value::b32(&cur),
                empty(),
                N(900_000),
                Value::b32(&ZERO32),
                fee(),
                Value::b32(&root.hash()),
                N(0),
            ]);
            cx_with(maker, 53, 210, |cx| run(&mut s, cx, 0x142b, &create)).unwrap();
            let id = ids::object_id(&[53; 32], 0, 0x1727);
            assert_eq!(held_money::held(&s, &id, &cur), Ok(if buy { 200 } else { 0 }));
            let unit = |s: &State, sn| typed::get::<Unit, _>(s, &keys::unit(&W, 1, sn)).unwrap();
            assert_eq!(unit(&s, 2).lock_ref, if buy { ZERO32 } else { id });
            let fill = |s: &mut State, limit| {
                cx_with(3 - maker, 54, 220, |cx| {
                    run(s, cx, 0x142c, &S(vec![Value::b32(&id), empty(), empty(), empty(), N(limit), fee()]))
                })
            };
            let u = unit(&s, 2);
            typed::put(&mut s, &keys::unit(&W, 1, 2), &Unit { content_version: 1, ..u.clone() }).unwrap();
            assert_eq!(fill(&mut s, 200), Err(Fail::field(codes::STALE_VERSION, 1)));
            typed::put(&mut s, &keys::unit(&W, 1, 2), &u).unwrap();
            if buy {
                let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(1), bps: 10_000 };
                typed::put(&mut s, &keys::split(&W, split::RESALE), &Split { shares: vec![share] }).unwrap();
                assert_eq!(fill(&mut s, 181), Err(Fail::field(0x3435, 5)));
                assert_eq!(held_money::held(&s, &id, &cur), Ok(200));
                let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(5), bps: 10_000 };
                typed::put(&mut s, &keys::split(&W, split::RESALE), &Split { shares: vec![share] }).unwrap();
            }
            if !buy {
                assert_eq!(fill(&mut s, 199), Err(Fail::field(0x3435, 5)))
            }
            fill(&mut s, if buy { 180 } else { 200 }).unwrap();
            for serial in 1..=2 {
                assert_eq!(unit(&s, serial).holder, word(2));
                assert_eq!(unit(&s, serial).lock_ref, ZERO32)
            }
            assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
            assert_eq!(money::balance(&s, HolderKind::Address, &word(1), &cur), Ok(180));
            assert_eq!(money::balance(&s, HolderKind::Address, &word(5), &cur), Ok(20));
        }
    }

    #[test]
    fn uniform_sale_allocates_by_level_then_arrival_and_refunds_at_expiry() {
        use crate::typed::{Covenant, Power};
        const P: u128 = 1_000_000_000_000_000;
        // Bidder 2 clears exactly at its bid. Bidder 4 wins at the lower
        // clearing price. Exercise a nonzero fee on each independently.
        for (expire, charged) in [(false, 2), (false, 4), (true, 4)] {
            let mut s = State::new();
            let cur = cx_with(1, 1, 1, |cx| cx.params.currency_asset);
            let w = Work {
                birth_currency: cur,
                status: Work::OPEN,
                conservation_tier: no::tier::CONSERVATION_WAIVED,
                ..Default::default()
            };
            let c = NftClass {
                binding: no::binding::FREE,
                variation: no::variation::IDENTICAL,
                numbering: no::numbering::AT_MINT,
                supply_rule: no::supply::MARKET,
                sale_handler: no::sale::UNIFORM,
                cap: 2,
                start_ms: 1,
                end_ms: 200,
                price: P,
                pay_asset: cur,
                ..Default::default()
            };
            typed::put(&mut s, &keys::work(&W), &w).unwrap();
            typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
            let power = Power {
                power: no::power::MINT,
                holder: no::holder::CREATOR,
                rule: no::rule::PRIMARY,
                ..Default::default()
            };
            typed::put(&mut s, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
            let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(5), bps: 10_000 };
            typed::put(&mut s, &keys::split(&W, split::PRIMARY), &Split { shares: vec![share] }).unwrap();
            let mut ids = vec![];
            let pr = crate::typed::Principal { kind: 1, status: crate::typed::Principal::ACTIVE, ..Default::default() };
            typed::put(&mut s, &keys::principal(&[61; 32]), &pr).unwrap();
            let bid_price = if charged == 4 { P * 105 / 100 } else { P };
            let reserved = bid_price + 2 * (bid_price / 40 + 1);
            let bal = |s: &State, i| money::balance(s, HolderKind::Address, &word(i), &cur).unwrap();
            let recipient = |s: &State| money::balance(s, HolderKind::Principal, &[61; 32], &cur).unwrap();
            for i in 2..=4 {
                money::credit_unbound(&mut s, &[i; 20], &cur, 3 * P, 1).unwrap();
                let level = if i == 4 { 1 } else { 0 };
                let bid = |s: &mut State, p| {
                    cx_with(i, i, 100, |cx| {
                        run(
                            s,
                            cx,
                            0x1425,
                            &S(vec![
                                Value::b32(&W),
                                N(1),
                                N(level),
                                N(1),
                                N(p),
                                if i == charged { S(vec![Value::b32(&[61; 32]), N(250), N(1)]) } else { fee() },
                            ]),
                        )
                    })
                };
                assert_eq!(bid(&mut s, 1), Err(Fail::field(codes::PRICE_MISMATCH, 5)));
                bid(&mut s, if i == 4 { P * 105 / 100 } else { P }).unwrap();
                let id = ids::object_id(&[i; 32], 0, 0x1723);
                let held = if i == charged {
                    reserved
                } else if i == 4 {
                    P * 105 / 100
                } else {
                    P
                };
                assert_eq!(held_money::held(&s, &id, &cur), Ok(held));
                assert_eq!(bal(&s, i), 3 * P - held);
                ids.push(id);
            }
            assert!(cx_with(8, 8, 200, |cx| has_open_sales(&s, cx.params, &W).unwrap()));
            let after_bid = bal(&s, charged);
            assert_eq!((bal(&s, 5), recipient(&s)), (0, 0));
            ids.sort();
            if expire {
                let due_time = 200 + SETTLE;
                for id in &ids {
                    let it = Item { kind: sales::END, due_time, object_ref: *id, data: vec![] };
                    cx_with(8, 8, due_time, |cx| {
                        run_item(
                            &mut s,
                            &it,
                            &Env { block: *cx.block, params: cx.params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL },
                        )
                    })
                    .unwrap();
                }
                assert_eq!((bal(&s, 5), recipient(&s)), (0, 0));
                assert_eq!(bal(&s, charged) - after_bid, reserved);
                for i in 2..=4 {
                    assert_eq!(bal(&s, i), 3 * P)
                }
            } else {
                let finish = |s: &mut State, t| {
                    cx_with(8, 8, t, |cx| {
                        run(
                            s,
                            cx,
                            0x1426,
                            &S(vec![Value::b32(&W), N(1), Value::List(ids.iter().map(Value::b32).collect())]),
                        )
                    })
                };
                let before = s.roots();
                assert_eq!(finish(&mut s, 199), Err(Fail::field(0x3415, 2)));
                assert_eq!(s.roots(), before);
                finish(&mut s, 200).unwrap();
                let fee = P / 40 + 1;
                // Sale bids credit the split on paid + F, then credit F to
                // the marketplace. Neither fee changes the winner's basis.
                let due = P + 2 * fee;
                let refund = bal(&s, charged) - after_bid;
                assert_eq!(refund, reserved - due);
                assert_eq!(refund == 0, charged == 2);
                assert_eq!(bal(&s, charged), 3 * P - due);
                assert_eq!(bal(&s, if charged == 2 { 4 } else { 2 }), 2 * P);
                assert_eq!(bal(&s, 3), 3 * P);
                assert_eq!(bal(&s, 5), 2 * P + fee);
                assert_eq!(recipient(&s), fee);
                assert_eq!(bal(&s, 5) + recipient(&s) + refund, P + reserved);
                let mut holders = vec![];
                for sn in 1..=2 {
                    let u = typed::get::<Unit, _>(&s, &keys::unit(&W, 1, sn)).unwrap();
                    holders.push(u.holder);
                    assert_eq!(u.basis, P)
                }
                holders.sort();
                assert_eq!(holders, vec![word(2), word(4)]);
            }
            assert!(!cx_with(8, 8, 200, |cx| has_open_sales(&s, cx.params, &W).unwrap()));
            for id in ids {
                assert_eq!(held_money::held(&s, &id, &cur), Ok(0))
            }
        }
    }

    #[test]
    fn first_bid_covers_the_sellers_minimum_net_of_royalties() {
        let (mut s, id, cur) = listing_with_keep(1, 900_000, 95);
        assert_eq!(bid(&mut s, &id, 2, 100), Err(Fail::field(0x343e, 2)));
        assert_eq!(held_money::held(&s, &id, &cur), Ok(0));
        bid(&mut s, &id, 2, 110).unwrap();
        assert_eq!(held_money::held(&s, &id, &cur), Ok(220));
    }

    #[test]
    fn retired_escrow_ends_once_without_delivering_the_lot() {
        use crate::typed::{Asset, Holding};
        for sealed_sale in [false, true] {
            let end = if sealed_sale { sealed::DAY + 100 } else { 900_000 };
            let (mut s, id, asset) = listing(if sealed_sale { 3 } else { 1 }, end.into());
            typed::put(
                &mut s,
                &keys::asset(&asset),
                &Asset { kind: 1, decimals: 18, issued: 2000, ..Default::default() },
            )
            .unwrap();
            let payer = word(2);
            let escrow = if sealed_sale {
                cx_with(2, 41, 500, |cx| {
                    run(&mut s, cx, 0x1428, &S(vec![Value::b32(&id), Value::b32(&[1; 32]), N(200)]))
                })
                .unwrap();
                ids::derived_id(&id, 0, 0x1726)
            } else {
                bid(&mut s, &id, 2, 100).unwrap();
                id
            };
            assert_eq!(held_money::held(&s, &escrow, &asset), Ok(200));
            let due_time = end + MAX_EXTEND + SETTLE;
            let mut r = Rules::market_preview(ZERO32);
            r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
            r.currency_asset = ids::asset_6529();
            let p = Params::new(r);
            let env = Env {
                block: Block { height: 100, time_ms: due_time },
                params: &p,
                tdh: &NO_TDH,
                entry_ordinal: &NO_ORDINAL,
            };
            let mut it =
                Item { kind: if sealed_sale { sealed::END } else { END }, due_time, object_ref: id, data: vec![] };
            run_item(&mut s, &it, &env).unwrap();
            if sealed_sale {
                assert_eq!(held_money::held(&s, &escrow, &asset), Ok(200));
                it.kind = sealed::BID_END;
                it.data = payer.to_vec();
                run_item(&mut s, &it, &env).unwrap();
            }
            run_item(&mut s, &it, &env).unwrap();
            assert_eq!(held_money::held(&s, &escrow, &asset), Ok(0));
            assert_eq!(typed::get::<Asset, _>(&s, &keys::asset(&asset)).unwrap().burned, 200);
            assert_eq!(money::balance(&s, HolderKind::Address, &payer, &asset), Ok(800));
            assert_eq!(money::balance(&s, HolderKind::Address, &payer, &p.currency_asset), Ok(0));
            let h = typed::get::<Holding, _>(&s, &keys::holding(&W, 1, &word(1))).unwrap();
            assert_eq!((h.quantity, h.locked), (2, 0));
            assert_eq!(typed::get::<Holding, _>(&s, &keys::holding(&W, 1, &payer)).unwrap().quantity, 0);
        }
    }
}
