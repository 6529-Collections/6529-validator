//! Uniform-price primary sales. The standing result depends only on the
//! 128 level counts. A bid's starting offset resolves ties without a scan.
use super::*;
use crate::handlers::beyond::{authority, fund, roles};
use crate::{
    handlers::nft,
    typed::{Care, Collection, Covenant},
};

pub(super) const END: u16 = 0x0f89;
const CAP: u64 = i64::MAX as u64;
const STEP_BPS: u128 = 500;
const BREADTH_BPS: u128 = 9_000;

fn book_key(p: &Params, work: &B32, ci: u8) -> Vec<u8> {
    if layout::catalogue(p) {
        keys::sale(work, ci)
    } else {
        [&[0xe1, 0x12][..], &class_id(work, ci)].concat()
    }
}
fn arr<const N: usize>(v: &[u8]) -> Result<[u8; N], ExecError> {
    v.try_into().map_err(|_| BAD)
}
fn count(s: &dyn StateView, p: &Params, id: &B32) -> Result<u64, ExecError> {
    if layout::catalogue(p) {
        let fields = records::read(s, &keys::open_sales(id))?;
        return u64::try_from(fields[0].as_uint().ok_or(BAD)?).map_err(|_| BAD);
    }
    let Some(v) = s.get(&[&[0xe1, 0x14][..], id].concat()).map_err(AccessError::State)? else { return Ok(0) };
    if v.len() != 12 || v[..4] != [0xe1, 0x14, 0, 1] {
        return Err(BAD);
    }
    Ok(u64::from_be_bytes(arr(&v[4..])?))
}
pub fn has_open_sales(s: &dyn StateView, p: &Params, id: &B32) -> Result<bool, ExecError> {
    Ok(count(s, p, id)? > 0)
}
fn next_counts(s: &dyn StateView, p: &Params, w: &Work, id: &B32, open: bool) -> Result<Vec<(B32, u64)>, Fail> {
    let mut counts = vec![];
    for object in [*id, w.collection_id].into_iter().filter(|k| *k != ZERO32) {
        let n = count(s, p, &object)?;
        if open && layout::catalogue(p) && n == u64::from(u32::MAX) {
            return Err(Fail::field(codes::ARITHMETIC, 0));
        }
        let next = if open { n.checked_add(1) } else { n.checked_sub(1) }.ok_or(BAD)?;
        counts.push((object, next));
    }
    Ok(counts)
}
fn write_counts(s: &mut dyn StateWrite, p: &Params, counts: Vec<(B32, u64)>) -> Result<(), ExecError> {
    for (object, next) in counts {
        if layout::catalogue(p) {
            // The registered u32 counter disappears at zero.
            records::write(s, &keys::open_sales(&object), vec![Value::Uint(next.into())])?;
            continue;
        }
        let k = [&[0xe1, 0x14][..], &object].concat();
        if next == 0 {
            s.delete(&k).map_err(AccessError::State)?
        } else {
            let mut v = vec![0xe1, 0x14, 0, 1];
            v.extend(next.to_be_bytes());
            s.set(&k, v).map_err(AccessError::State)?
        }
    }
    Ok(())
}
struct Book {
    bound: u16,
    open: u64,
    closed: bool,
    levels: [u64; 128],
}
impl Book {
    fn fields(&self, c: &NftClass) -> Result<Vec<Value>, ExecError> {
        use Value::Uint as N;
        let clear = clear_sale(self, c)?;
        // Only this sale issues units of its MARKET class. Subsequent
        // transfers and burns leave the number issued unchanged.
        if self.bound == 0 || self.open == 0 || c.minted > clear.count || (!self.closed && c.minted != 0) {
            return Err(BAD);
        }
        Ok(vec![
            Value::b32(&c.pay_asset),
            N(base_price(c.price)),
            N(BREADTH_BPS),
            N(self.bound.into()),
            N(if c.cap == 0 { CAP } else { c.cap }.into()),
            N(c.end_ms.into()),
            N(c.end_ms.checked_add(SETTLE).ok_or(BAD)?.into()),
            N(self.open.into()),
            Value::List(self.levels.iter().map(|q| N((*q).into())).collect()),
            N(clear.level.into()),
            N(clear.count.into()),
            N(clear.marginal.into()),
            N(clear.price),
            N(c.minted.into()),
            N(self.closed.into()),
            N(STEP_BPS),
        ])
    }
    fn decode(v: &[u8], p: &Params, c: &NftClass) -> Result<Self, ExecError> {
        if layout::catalogue(p) {
            let fields = records::decode_value(keys::family::SALE, v).map_err(AccessError::Record)?;
            let mut levels = [0; 128];
            let qty = fields[8].as_list().filter(|a| a.len() == 128).ok_or(BAD)?;
            for (q, value) in levels.iter_mut().zip(qty) {
                *q = value.as_uint().filter(|v| *v <= CAP.into()).ok_or(BAD)? as u64;
            }
            let book = Self {
                bound: fields[3].as_uint().ok_or(BAD)? as u16,
                open: fields[7].as_uint().ok_or(BAD)? as u64,
                closed: fields[14].as_uint() == Some(1),
                levels,
            };
            // Verify the frozen terms and the standing result before
            // applying a bid, settlement or expiry.
            if book.fields(c)? != fields {
                return Err(BAD);
            }
            return Ok(book);
        }
        if v.len() != 1039 || v[..4] != [0xe1, 0x12, 0, 1] || v[14] > 1 {
            return Err(BAD);
        }
        let mut levels = [0; 128];
        for (q, b) in levels.iter_mut().zip(v[15..].chunks_exact(8)) {
            *q = u64::from_be_bytes(arr(b)?)
        }
        Ok(Self {
            bound: u16::from_be_bytes(arr(&v[4..6])?),
            open: u64::from_be_bytes(arr(&v[6..14])?),
            closed: v[14] == 1,
            levels,
        })
    }
    fn put(&self, s: &mut dyn StateWrite, p: &Params, k: &[u8], c: &NftClass) -> Result<(), ExecError> {
        if layout::catalogue(p) {
            return Ok(records::write(s, k, self.fields(c)?)?);
        }
        let mut v = vec![0xe1, 0x12, 0, 1];
        v.extend(self.bound.to_be_bytes());
        v.extend(self.open.to_be_bytes());
        v.push(self.closed.into());
        for q in self.levels {
            v.extend(q.to_be_bytes())
        }
        Ok(s.set(k, v).map_err(AccessError::State)?)
    }
}
struct BidRow {
    fee: chain_tx::market_ops::Fee,
    work: B32,
    ci: u8,
    buyer: B32,
    level: u8,
    qty: u64,
    start: u64,
}
impl BidRow {
    fn read(s: &dyn StateView, p: &Params, id: &B32) -> Result<Option<Self>, ExecError> {
        let Some(v) = s.get(&Family::SaleBid.key(p, id)).map_err(AccessError::State)? else { return Ok(None) };
        if v.len() < 86 || v[..3] != Family::SaleBid.header(p)[..3] || v[69] >= 128 {
            return Err(BAD);
        }
        let (fee, end) = fees::load(&v, 86)?;
        if end != v.len() {
            return Err(BAD);
        }
        Ok(Some(Self {
            fee,
            work: arr(&v[4..36])?,
            ci: v[36],
            buyer: arr(&v[37..69])?,
            level: v[69],
            qty: u64::from_be_bytes(arr(&v[70..78])?),
            start: u64::from_be_bytes(arr(&v[78..86])?),
        }))
    }
    fn put(&self, s: &mut dyn StateWrite, p: &Params, id: &B32) -> Result<(), ExecError> {
        let mut v = Family::SaleBid.header(p).to_vec();
        v.extend(self.work);
        v.push(self.ci);
        v.extend(self.buyer);
        v.push(self.level);
        v.extend(self.qty.to_be_bytes());
        v.extend(self.start.to_be_bytes());
        fees::store(&mut v, &self.fee);
        Ok(s.set(&Family::SaleBid.key(p, id), v).map_err(AccessError::State)?)
    }
}
fn base_price(price: u128) -> u128 {
    if price == 0 {
        chain_tx::nft_ops::MARKET_LADDER_FLOOR
    } else {
        price
    }
}
fn prices(base: u128) -> [u128; 128] {
    let mut g = 1_000_000u128;
    let b = base_price(base);
    std::array::from_fn(|_| {
        let p = b * g / 1_000_000;
        g = g * (10_000 + STEP_BPS) / 10_000;
        p
    })
}
// Compare weighted revenues as three 64-bit limbs. A price is at most
// 2.1e28, so multiplying it by 10,000 before splitting fits in u128.
fn revenue(price: u128, q: u64, weight: u128) -> (u128, u64) {
    let p = price * weight;
    let low = u128::from(p as u64) * u128::from(q);
    ((p >> 64) * u128::from(q) + (low >> 64), low as u64)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResultRow {
    level: u8,
    price: u128,
    count: u64,
    marginal: u64,
}
impl ResultRow {
    fn won(&self, b: &BidRow) -> u64 {
        match b.level.cmp(&self.level) {
            std::cmp::Ordering::Greater => b.qty,
            std::cmp::Ordering::Equal => self.marginal.saturating_sub(b.start).min(b.qty),
            _ => 0,
        }
    }
}
fn clear_sale(book: &Book, c: &NftClass) -> Result<ResultRow, ExecError> {
    let cap = if c.cap == 0 { CAP } else { c.cap };
    let ladder = prices(c.price);
    let mut above = 0;
    let mut rows = vec![];
    for i in (0..128).rev() {
        if above == cap {
            break;
        }
        let q = book.levels[i].min(cap - above);
        if q == 0 {
            continue;
        }
        above += q;
        if ladder[i] > market_ext::MAX {
            return Err(BAD);
        }
        rows.push(ResultRow { level: i as u8, price: ladder[i], count: above, marginal: q });
    }
    let best = rows.iter().map(|r| revenue(r.price, r.count, BREADTH_BPS)).max().ok_or(BAD)?;
    rows.into_iter().rev().find(|r| revenue(r.price, r.count, 10_000) >= best).ok_or(BAD)
}

fn first(s: &dyn StateView, cx: &Cx<'_>, work: &B32, w: &Work, c: &NftClass) -> Result<Book, Fail> {
    if c.closes_ms != 0 {
        return Err(Fail::field(codes::CLASS_CLOSED, 2));
    }
    let cov = typed::get::<Covenant, _>(s, &keys::covenant(work))?;
    let coll = if w.collection_id == ZERO32 {
        None
    } else {
        Some(typed::get_present::<Collection, _>(s, &keys::collection(&w.collection_id), "the work's collection")?)
    };
    let power = nft::in_force(&cov, coll.as_ref(), no::power::MINT, cx.block.time_ms)
        .ok_or(Fail::field(codes::POWER_NOT_HELD, 1))?;
    if chain_tx::actions::active(cx.params) && matches!(power.holder, 3 | 5 | 6 | 8 | 9) {
        let party = authority::party(s, work, power.reference[31], cx.block.time_ms)?;
        if party.next_ms != 0 && party.next_ref == ZERO32 {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
    }
    if power.ends_ms != 0
        || power.standing_ends_ms != 0
        || coll.as_ref().is_some_and(|x| x.bans.iter().any(|v| v.power == no::power::MINT))
    {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    }
    let tier = coll.map_or(w.conservation_tier, |x| x.conservation_tier);
    if matches!(tier, no::tier::MUSEUM_GRADE | no::tier::MUSEUM_GRADE_LITE)
        && w.floor & 0x8000 == 0
        && typed::get::<Care, _>(s, &keys::care(work))?.families.count_ones() < 2
    {
        return Err(Fail::field(codes::FLOOR_UNMET, 1));
    }
    let primary = typed::get::<Split, _>(s, &keys::split(work, split::PRIMARY))?;
    if primary.shares.iter().any(|x| x.recipient_kind != no::recipient::ADDRESS || word_address(&x.recipient).is_none())
        || primary.shares.iter().map(|x| u32::from(x.bps)).sum::<u32>() != 10_000
    {
        return Err(Fail::field(codes::CLASS_RULE, 2));
    }
    Ok(Book { bound: cx.params.max_mint_units, open: 0, closed: false, levels: [0; 128] })
}
pub(super) fn bid(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &[Value], address: &[u8; 20]) -> Result<(), Fail> {
    let work = a[0].as_b32().ok_or(BAD)?;
    let ci = a[1].as_uint().ok_or(BAD)? as u8;
    let level = a[2].as_uint().ok_or(BAD)? as u8;
    let qty = a[3].as_uint().ok_or(BAD)? as u64;
    let price = a[4].as_uint().ok_or(BAD)?;
    let now = cx.block.time_ms;
    let wk = keys::work(&work);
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
    let ck = keys::nft_class(&work, ci);
    if !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let c = typed::get::<NftClass, _>(&*s, &ck)?;
    if c.variation != no::variation::IDENTICAL
        || c.supply_rule != no::supply::MARKET
        || c.sale_handler != no::sale::UNIFORM
        || !matches!(c.numbering, no::numbering::NONE | no::numbering::AT_MINT)
        || c.binding != no::binding::FREE
    {
        return Err(Fail::field(codes::CLASS_RULE, 2));
    }
    if c.pay_asset != cx.params.currency_asset {
        return Err(Fail::field(codes::ORDER_CURRENCY, 2));
    }
    if now < c.start_ms || now >= c.end_ms {
        return Err(Fail::field(0x3415, 2));
    }
    let key = book_key(cx.params, &work, ci);
    if chain_tx::actions::active(cx.params) {
        roles::checked_issue(s, cx, &work, ci, qty, now, false)?;
        let mut preview = chain_state::Overlay::new(&*s);
        fund::limit_ordinary(&mut preview, cx, &work, ci, None, Some(&holder_of(address)), qty)?;
    }
    let mut book = match s.get(&key).map_err(AccessError::State)? {
        Some(v) => Book::decode(&v, cx.params, &c)?,
        None => first(&*s, cx, &work, &w, &c)?,
    };
    let until = c.end_ms.checked_add(SETTLE).ok_or(Fail::field(0x3439, 2))?;
    if until - now > 365 * sealed::DAY {
        return Err(Fail::field(0x3439, 2));
    }
    if prices(c.price)[level as usize] != price {
        return Err(Fail::field(codes::PRICE_MISMATCH, 5));
    }
    if c.numbering == no::numbering::AT_MINT && qty > book.bound.into() {
        return Err(Fail::field(codes::LIMIT, 4));
    }
    let fee = fees::read(&*s, &a[5], 6)?;
    let total = fees::funding(price, qty, &fee).ok_or(Fail::field(0x1008, 5))?;
    let start = book.levels[level as usize];
    book.levels[level as usize] = start.checked_add(qty).filter(|q| *q <= CAP).ok_or(Fail::field(0x1008, 4))?;
    let buyer = holder_of(address);
    if money::balance(&*s, HolderKind::Address, &buyer, &c.pay_asset)? < total {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 5));
    }
    let id = ids::object_id(cx.tx_id, 0, 0x1723);
    let counts = if book.open == 0 { next_counts(s, cx.params, &w, &work, true)? } else { vec![] };
    book.open = book.open.checked_add(1).ok_or(Fail::field(codes::LIMIT, 4))?;
    held_money::hold(s, cx.params, address, &id, &c.pay_asset, total)?;
    write_counts(s, cx.params, counts)?;
    book.put(s, cx.params, &key, &c)?;
    BidRow { work, ci, buyer, level, qty, start, fee }.put(s, cx.params, &id)?;
    queue::add(s, queue::MARKET, now, Item { kind: END, due_time: until, object_ref: id, data: vec![] })?;
    Ok(())
}

fn issue(
    s: &mut dyn StateWrite,
    ctx: &mut Settle,
    row: &BidRow,
    id: &B32,
    won: u64,
    price: u128,
    b: &Block,
) -> Result<(), Fail> {
    let ci = row.ci;
    let c = &mut ctx.class;
    let mut h = Holder::read(&*s, &row.work, ci, &ctx.work, &row.buyer)?;
    h.acquire(won, b.time_ms, price)?;
    h.write_class(s, &row.work, ci, &ctx.work, c)?;
    let after = c.minted.checked_add(won).filter(|q| *q <= CAP && (c.cap == 0 || *q <= c.cap)).ok_or(BAD)?;
    if c.numbering == no::numbering::AT_MINT {
        for serial in c.minted + 1..=after {
            let u = Unit {
                holder: row.buyer,
                status: Unit::HELD,
                acquired_ms: b.time_ms,
                holder_count: 1,
                basis: price,
                high_price: price,
                mint_ref: *id,
                history_root: event_root(
                    &ZERO32,
                    nft::event::MINTED,
                    b.time_ms,
                    id,
                    &row.buyer,
                    id,
                    class_quantity(ci, 1),
                    price,
                ),
                ..Default::default()
            };
            typed::put(s, &keys::unit(&row.work, ci, serial), &u)?;
        }
    } else {
        ctx.work.provenance_root = event_root(
            &ctx.work.provenance_root,
            nft::event::MINTED,
            b.time_ms,
            id,
            &row.buyer,
            id,
            class_quantity(ci, won),
            price,
        );
    }
    c.minted = after;
    c.last_price = price;
    c.high_price = c.high_price.max(price);
    c.low_price = if c.low_price == 0 { price } else { c.low_price.min(price) };
    c.sale_count = c.sale_count.saturating_add(won);
    c.volume = c.volume.saturating_add(price * u128::from(won));
    Ok(())
}
struct Closing<'a> {
    p: &'a Params,
    b: &'a Block,
    cause: &'a B32,
    work: B32,
    ci: u8,
}
impl Closing<'_> {
    fn apply(self, s: &mut dyn StateWrite, ids: &[B32], _cx: Option<&Cx<'_>>) -> Result<(), Fail> {
        let Self { p, b, cause, work, ci } = self;
        let class = class_id(&work, ci);
        let key = book_key(p, &work, ci);
        let raw = s.get(&key).map_err(AccessError::State)?.ok_or(Fail::field(codes::NOT_FOUND, 2))?;
        let mut ctx = Settle::read(&*s, &work, ci)?;
        let mut book = Book::decode(&raw, p, &ctx.class)?;
        let asset = ctx.class.pay_asset;
        let end = ctx.class.end_ms;
        let stale = retired(p, &ctx.work.birth_currency) || asset != p.currency_asset;
        if !stale && b.time_ms < end {
            return Err(Fail::field(0x3415, 2));
        }
        let refund = stale || b.time_ms >= end + SETTLE;
        let clear = clear_sale(&book, &ctx.class)?;
        let mut entries = vec![];
        let mut total = 0u128;
        for (i, id) in ids.iter().enumerate() {
            let Some(row) = BidRow::read(&*s, p, id)? else { continue };
            if row.work != work || row.ci != ci {
                return Err(rule(codes::NOT_FOUND, 3, i as u32 + 1));
            }
            let won = if refund { 0 } else { clear.won(&row) };
            total += u128::from(won);
            entries.push((id, row, won));
        }
        if ctx.class.numbering == no::numbering::AT_MINT && total > book.bound.into() {
            return Err(Fail::field(codes::LIMIT, 3));
        }
        // Queue expiry only returns money. Run the issue hooks once for
        // the contiguous range assigned by a successful settlement.
        let issuing = if total != 0 && chain_tx::actions::active(p) {
            let cx = _cx.ok_or(BAD)?;
            let n = u64::try_from(total).map_err(|_| BAD)?;
            roles::checked_issue(s, cx, &work, ci, n, b.time_ms, true)?;
            Some((cx, n, ctx.class.minted.checked_add(1).ok_or(BAD)?))
        } else {
            None
        };
        if !book.closed && b.time_ms >= end {
            ctx.work.provenance_root = event_root(
                &ctx.work.provenance_root,
                22,
                b.time_ms,
                cause,
                &ZERO32,
                &class,
                class_quantity(ci, clear.count),
                clear.price,
            );
            book.closed = true;
        }
        for (id, row, won) in entries {
            if asset != p.currency_asset {
                held_money::drop_retired(s, id, &asset, &p.currency_asset)?;
            } else {
                if won > 0 {
                    if let Some((cx, _, _)) = issuing {
                        fund::limit_ordinary(s, cx, &work, ci, None, Some(&row.buyer), won)?;
                    }
                    let paid = u128::from(won) * clear.price;
                    let shares = ctx.primary.shares.iter().collect::<Vec<_>>();
                    let fee = chain_tx::market_ops::fee(&row.fee, paid, won).ok_or(BAD)?;
                    pay_shares(s, id, &asset, &shares, paid + fee, 10_000, b.height)?;
                    issue(s, &mut ctx, &row, id, won, clear.price, b)?;
                    if fee > 0 {
                        let (to, _) = crate::heirs::heir(&*s, &row.fee.recipient)?;
                        money::debit(s, held_money::KIND, id, &asset, fee)?;
                        money::credit(s, HolderKind::Principal, &to, &asset, fee)?;
                        ctx.work.provenance_root = event_root(
                            &ctx.work.provenance_root,
                            event::FEE_PAID,
                            b.time_ms,
                            cause,
                            &row.fee.recipient,
                            &row.buyer,
                            2,
                            fee,
                        );
                    }
                }
                let left = held_money::held(&*s, id, &asset)?;
                held_money::pay_out(s, id, &asset, &word_address(&row.buyer).ok_or(BAD)?, left, b.height)?;
            }
            book.open = book.open.checked_sub(1).ok_or(BAD)?;
            s.delete(&Family::SaleBid.key(p, id)).map_err(AccessError::State)?;
        }
        ctx.write(s, &work, ci)?;
        if let Some((cx, n, first)) = issuing {
            roles::noted_issue(s, cx, &work, ci, n, first, b.time_ms, true)?;
        }
        if book.open == 0 {
            let counts = next_counts(s, p, &ctx.work, &work, false)?;
            write_counts(s, p, counts)?;
            s.delete(&key).map_err(AccessError::State)?;
        } else {
            book.put(s, p, &key, &ctx.class)?
        }
        Ok(())
    }
}
pub(super) fn settle_bids(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    work: B32,
    ci: u8,
    entries: &[Value],
) -> Result<(), Fail> {
    cx.meter.add(price::catalogue::SALE_ENTRY * entries.len() as u64)?;
    let ids = entries.iter().map(|v| v.as_b32().ok_or(BAD)).collect::<Result<Vec<_>, _>>()?;
    ownership::fold(s, cx, &work, ci)?;
    Closing { p: cx.params, b: cx.block, cause: cx.tx_id, work, ci }.apply(s, &ids, Some(cx))
}
pub(super) fn expire(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<(), ExecError> {
    let Some(row) = BidRow::read(&*s, env.params, &it.object_ref)? else { return Ok(()) };
    let c = typed::get_present::<NftClass, _>(&*s, &keys::nft_class(&row.work, row.ci), "sale class")?;
    if c.end_ms + SETTLE != it.due_time {
        return Err(BAD);
    }
    Closing { p: env.params, b: &env.block, cause: &it.object_ref, work: row.work, ci: row.ci }
        .apply(s, &[it.object_ref], None)
        .map_err(stop)
}

#[cfg(test)]
#[test]
fn revenue_uses_the_largest_broad_enough_count_without_overflow() {
    let mut book = Book { bound: 16, open: 2, closed: false, levels: [0; 128] };
    book.levels[0] = 1;
    book.levels[1] = CAP - 1;
    let c = NftClass { price: market_ext::MAX / 2, ..Default::default() };
    let r = clear_sale(&book, &c).unwrap();
    assert_eq!((r.count, r.level, r.marginal), (CAP, 0, 1));
    book.levels[1] = 0;
    book.levels[10] = CAP - 1;
    let r = clear_sale(&book, &c).unwrap();
    assert_eq!((r.count, r.level, r.marginal), (CAP - 1, 10, CAP - 1));
}
