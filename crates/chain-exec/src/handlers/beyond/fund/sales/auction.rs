use super::*;

fn read_sale(s: &dyn StateView, p: &Params, id: &B32) -> Result<(Sale, Auction), Fail> {
    Ok((load(s, &k(SALE, id), 1)?, Auction::read(s, p, id)?.ok_or(Fail::field(0x1002, 1))?))
}
fn royalty(cl: &NftClass, u: &Unit, t: u64, principal: u128, price: u128) -> Result<u128, Fail> {
    Ok(market::right(cl, t, 1, principal.max(price), u.basis)?.min(price))
}
fn binding(w: &B32, wr: &Work, c: u8, n: u64, u: &Unit) -> B32 {
    market::unit_bind(&market::work_bind(w, wr), c, n, u)
}
fn distinct(s: &dyn StateView, from: &B32, to: &B32) -> Result<(), Fail> {
    let owner = wallet_owner(s, from)?;
    let p = wallet_owner(s, to)?;
    need(heir(s, &owner)? != heir(s, &p)?, 0x3407, 1)
}
fn bidder(s: &dyn StateView, cx: &Cx, w: &B32, c: u8, from: &B32, to: &B32) -> Result<(), Fail> {
    distinct(s, from, to)?;
    let mut preview = Overlay::new(s);
    limit_ordinary(&mut preview, cx, w, c, Some(from), Some(to), 1)
}
pub(in crate::handlers::beyond::fund) fn open(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    f: Args<'_>,
) -> Result<(), Fail> {
    let (c, n, hold, reserve, now) = (f.u(2), f.t(3), f.w(4), f.n(6), cx.block.time_ms);
    let wr = work(s, w)?;
    let cl = class(s, w, c, 2)?;
    let uk = keys::unit(w, c, n);
    let mut u = typed::get::<Unit, _>(s, &uk)?;
    need(u.status == Unit::HELD && u.flags & !0x63 == 8, 0x341a, 3)?;
    let (key, mut a) = stack(s, &u)?;
    need(key == sk(w, c, n), 0x1001, 3)?;
    let loan_sale = hold != ZERO32;
    let who = cx.header.principal;
    let place =
        if loan_sale { a.ranks.iter().position(|id| *id == hold).ok_or(Fail::field(0x1002, 4))? + 1 } else { 0 };
    if a.auction != ZERO32 {
        let old = load::<Sale>(s, &k(SALE, &a.auction), 3)?;
        need(loan_sale && (old.hold == ZERO32 || a.ranks[place..].contains(&old.hold)), 0x389a, 3)?;
        release(s, cx, &mut u, &a.auction, 5)?;
    }
    let act = if loan_sale { court::Leave::ListLien } else { court::Leave::List };
    court::checked_leave(s, cx, w, c, n, &u.holder, 1, now, act)?;
    let owner = wallet_owner(s, &u.holder)?;
    if !loan_sale {
        need(heir(s, &owner)? == who, 0x1004, 3)?;
    }
    let mut window = 30 * DAY;
    let mut debt = 0;
    let mut base = 0;
    let mut senior_principal = 0;
    let asset = cx.params.currency_asset;
    let mut ranks = Vec::new();
    for (j, id) in a.ranks.iter().enumerate() {
        let h = load::<LoanHold>(s, &k(HOLD, id), 4)?;
        let l = load::<Loan>(s, &k(LOAN, id), 4)?;
        need(h.work == *w && h.class == c && h.serial == n && l.asset == asset, 0x1001, 4)?;
        let t = clock(s, id)?;
        let expired = l.status == 3 && now >= l.call_end.saturating_add(t.held);
        if *id == hold {
            need(expired, 0x3497, 4)?;
            need(who == heir(s, &h.party)?, 0x1004, 4)?;
            if f.u(5) == 0 {
                // Test exactly the price of taking this unit. Paying out
                // the senior loans adds their capital to the taker's basis.
                let taking = plus(senior_principal, l.principal)?;
                let barred = match market::lien_check(s, cx, w, c, &u, &cx.header.key_id, taking, true)
                    .and_then(|_| bidder(s, cx, w, c, &u.holder, &cx.header.key_id))
                {
                    Ok(()) => false,
                    Err(Fail::Rule(_)) => true,
                    Err(e) => return Err(e),
                };
                need(
                    barred
                        && t.unsold >= l.call
                        && now < t.unsold.saturating_add(t.held).saturating_add(l.window.min(30 * DAY)),
                    0x389b,
                    5,
                )?;
            }
            base = l.principal;
            window = window.min(l.window);
        }
        if l.status == 1 {
            erase(s, id)?;
            continue;
        }
        if !loan_sale {
            need(!expired, 0x389a, 3)?;
            window = window.min(l.window);
        }
        if j + 1 < place {
            senior_principal = plus(senior_principal, l.principal)?;
        }
        if !loan_sale || j + 1 < place || j + 1 == place && f.u(5) != 0 {
            debt = plus(debt, l.repay)?;
        }
        ranks.push(*id);
    }
    need(!ranks.is_empty(), 0x3497, 3)?;
    let end = if loan_sale { now.saturating_add(window) } else { f.t(7) };
    need(end > now, 0x100e, 7)?;
    need(end - now <= window, 0x1006, 7)?;
    let net = |p| royalty(&cl, &u, now, base, p).map(|r| p - r);
    need(net(reserve)? >= debt && (!loan_sale || reserve == 1 || net(reserve - 1)? < debt), 0x389b, 6)?;
    let id = ids::object_id(cx.tx_id, 0, 0x1721);
    let mk = keys::maker_orders(&u.holder);
    let mut m = typed::get::<MakerOrders, _>(s, &mk)?;
    m.open = m.open.checked_add(1).ok_or(Fail::field(0x1008, 2))?;
    typed::put(s, &mk, &m)?;
    let bind = if f.u(8) == 1 { ZERO32 } else { binding(w, &wr, c, n, &u) };
    let lot = Order {
        maker: u.holder,
        side: market_ops::side::SELL,
        work_id: *w,
        class_index: c,
        serial: n,
        quantity: 1,
        filled: 0,
        unit_price: reserve,
        end_unit_price: reserve,
        pay_asset: asset,
        start_ms: now,
        expires_ms: end,
        taker: ZERO32,
        maker_fee: Default::default(),
        min_keep: 0,
        bind,
        counter: m.counter,
    };
    let hard = end.checked_add(DAY).ok_or(Fail::field(0x1006, 7))?;
    Auction { lot, hard, buyer: ZERO32, tx: ZERO32, price: 0, best_fee: Default::default(), basis_at: None }
        .put(s, cx.params, &id)?;
    queue::add(
        s,
        queue::MARKET,
        now,
        Item {
            kind: 0x0f88,
            due_time: hard.checked_add(7 * DAY).ok_or(Fail::field(0x1006, 7))?,
            object_ref: id,
            data: vec![1],
        },
    )?;
    write(s, &k(SALE, &id), &Sale { work: *w, class: c, serial: n, hold, opener: who, opened: now, pay_to: owner })?;
    a.ranks = ranks;
    a.auction = id;
    save_stack(s, &key, &a, &mut u)?;
    u.history_root = nft::event_root(&u.history_root, 157, now, cx.tx_id, &who, &id, place as u64, reserve);
    typed::put(s, &uk, &u)?;
    Ok(())
}

fn finish(s: &mut dyn StateWrite, id: &B32, x: &Auction, p: &Params, height: u64) -> Result<(), Fail> {
    x.refund(*id, s, p, height)?;
    let mk = keys::maker_orders(&x.lot.maker);
    let mut m = typed::get::<MakerOrders, _>(s, &mk)?;
    m.open = m.open.checked_sub(1).ok_or(ExecError::Invariant("lien order count"))?;
    typed::put(s, &mk, &m)?;
    remove(s, &k(SALE, id))?;
    remove(s, &extended::key(p, id))
}
pub(super) fn release(s: &mut dyn StateWrite, cx: &Cx, u: &mut Unit, id: &B32, reason: u64) -> Result<(), Fail> {
    let (_, x) = read_sale(s, cx.params, id)?;
    finish(s, id, &x, cx.params, cx.block.height)?;
    u.history_root =
        nft::event_root(&u.history_root, 158, cx.block.time_ms, cx.tx_id, &cx.header.principal, id, reason, 0);
    Ok(())
}

pub fn auction(s: &mut dyn StateWrite, cx: &Cx, code: u16, body: &Value) -> Result<(), Fail> {
    let f = Args::new(body)?;
    let id = f.w(1);
    let Signer::PreIdentity { address } = cx.signer else { return Err(Fail::field(0x020d, 0)) };
    let buyer = address_word(address);
    let (a, mut x) = read_sale(s, cx.params, &id)?;
    let now = cx.block.time_ms;
    if code == 0x1424 {
        return settle(s, Some(cx), &id, &buyer, a, x, cx.params, now, cx.block.height);
    }
    let o = &x.lot;
    let wr = work(s, &a.work)?;
    let u = typed::get::<Unit, _>(s, &keys::unit(&a.work, a.class, a.serial))?;
    need(wr.birth_currency == cx.params.currency_asset && o.pay_asset == cx.params.currency_asset, 0x3411, 1)?;
    need(now >= o.start_ms && now < o.expires_ms, 0x3437, 1)?;
    need(u.flags & 8 != 0 && wallet_owner(s, &u.holder)? == a.pay_to, 0x341a, 1)?;
    need(o.bind == ZERO32 || binding(&a.work, &wr, a.class, a.serial, &u) == o.bind, 0x1001, 1)?;
    let (_, active) = stack(s, &u)?;
    need(active.auction == id && (a.hold == ZERO32 || active.ranks.contains(&a.hold)), 0x389a, 1)?;
    bidder(s, cx, &a.work, a.class, &u.holder, &buyer)?;
    let price = f.n(2);
    let min = if x.price == 0 { o.unit_price } else { plus(x.price, (x.price / 20).max(1))? };
    need(price >= min, 0x3438, 2)?;
    market::lien_check(s, cx, &a.work, a.class, &u, &buyer, price, true)?;
    let fee = extended::lien_fee(s, &f.0[2])?;
    market::lien_bid(s, cx, o, price, &fee, 2)?;
    let amount = market_ops::fee(&fee, price, 1).ok_or(Fail::field(0x1008, 2))?;
    let total = plus(plus(price, amount)?, amount)?;
    need(money::balance(s, HolderKind::Address, &buyer, &o.pay_asset)? >= total, 0x1007, 2)?;
    x.refund(id, s, cx.params, cx.block.height)?;
    held_money::hold(s, cx.params, address, &id, &o.pay_asset, total)?;
    x.lot.expires_ms = o.expires_ms.max(now.saturating_add(600_000).min(x.hard));
    x.buyer = buyer;
    x.price = price;
    x.best_fee = fee;
    x.tx = *cx.tx_id;
    x.put(s, cx.params, &id)?;
    Ok(())
}
pub fn auction_end(s: &mut dyn StateWrite, it: &Item, env: &Env) -> Result<(), Fail> {
    let id = &it.object_ref;
    if !sale_exists(s, id)? {
        return Ok(());
    }
    let (a, x) = read_sale(s, env.params, id)?;
    need(x.hard + 7 * DAY == it.due_time, 0x1001, 1)?;
    settle(s, None, id, &ZERO32, a, x, env.params, env.block.time_ms, env.block.height)
}

#[allow(clippy::too_many_arguments)]
fn settle(
    s: &mut dyn StateWrite,
    cx: Option<&Cx>,
    id: &B32,
    buyer: &B32,
    a: Sale,
    x: Auction,
    p: &Params,
    now: u64,
    height: u64,
) -> Result<(), Fail> {
    let w = a.work;
    let wr = work(s, &w)?;
    let uk = keys::unit(&w, a.class, a.serial);
    let mut u = typed::get::<Unit, _>(s, &uk)?;
    let key = sk(&w, a.class, a.serial);
    let mut stack = load::<Stack>(s, &key, 1)?;
    need(stack.auction == *id, 0x1001, 1)?;
    let o = &x.lot;
    let cause = cx.map_or(&ZERO32, |e| e.tx_id);
    let early = now < o.expires_ms;
    let opener = || -> Result<bool, Fail> { Ok(heir(s, &wallet_owner(s, buyer)?)? == heir(s, &a.opener)?) };
    let mut price = 0;
    let mode = if u.flags & 8 == 0 || a.hold != ZERO32 && !stack.ranks.contains(&a.hold) {
        3
    } else if o.bind != ZERO32 && binding(&w, &wr, a.class, a.serial, &u) != o.bind {
        need(!early || opener()?, 0x1004, 1)?;
        4
    } else if wr.birth_currency != p.currency_asset
        || o.pay_asset != p.currency_asset
        || x.price != 0 && now >= o.expires_ms + 7 * DAY
    {
        5
    } else if early {
        need(x.price == 0, 0x3437, 1)?;
        need(opener()?, 0x1004, 1)?;
        6
    } else if x.price == 0 {
        if a.hold != ZERO32 && o.bind == ZERO32 {
            match court::may_leave(s, &w, a.class, a.serial, &u.holder, 1, now, court::Leave::DeliverLien) {
                Ok(()) => {
                    let mut l = clock(s, &a.hold)?;
                    l.unsold = now.saturating_sub(l.held);
                    write(s, &k(CLOCK, &a.hold), &l)?;
                    7
                }
                Err(Fail::Rule(_)) => 5,
                Err(e) => return Err(e),
            }
        } else {
            2
        }
    } else {
        let cx = cx.ok_or(ExecError::Invariant("late auction delivery"))?;
        court::checked_leave(s, cx, &w, a.class, a.serial, &u.holder, 1, now, court::Leave::DeliverLien)?;
        // The leading bidder may have become the debtor by recovery
        // after its bid. Never dispose and acquire the same holding.
        distinct(s, &u.holder, &x.buyer)?;
        // The price and fee were checked at bid time. Settlement
        // transfers the committed consideration without repricing it.
        price = x.price;
        deliver(s, cx, id, &a, &x, &mut u, &wr, &key, stack.clone())?;
        1
    };
    if mode != 1 {
        if stack.ranks.is_empty() {
            // A recovery already cut all ranks. The lock now belongs
            // to whatever operation the new holder may have authorized.
            remove(s, &key)?;
        } else {
            stack.auction = ZERO32;
            save_stack(s, &key, &stack, &mut u)?;
        }
    }
    finish(s, id, &x, p, height)?;
    u.history_root = nft::event_root(&u.history_root, 158, now, cause, buyer, id, mode, price);
    typed::put(s, &uk, &u)?;
    Ok(())
}
#[allow(clippy::too_many_arguments)]
fn deliver(
    s: &mut dyn StateWrite,
    cx: &Cx,
    id: &B32,
    a: &Sale,
    x: &Auction,
    u: &mut Unit,
    wr: &Work,
    key: &[u8],
    ranks: Stack,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let asset = x.lot.pay_asset;
    let c = a.class;
    let w = a.work;
    crate::handlers::nft_rights::pot::fold(s, cx, &w, c)?;
    let mut cl = class(s, &w, c, 1)?;
    let base = if a.hold == ZERO32 { 0 } else { load::<Loan>(s, &k(LOAN, &a.hold), 1)?.principal };
    let right = royalty(&cl, u, now, base, x.price)?;
    let fee = market_ops::fee(&x.best_fee, x.price, 1).ok_or(Fail::field(0x1008, 1))?;
    let extra = royalty(&cl, u, now, base, plus(x.price, fee)?)?.saturating_sub(right).min(fee);
    let net = x.price - right;
    if right + extra != 0 {
        let split = typed::get::<Split, _>(s, &keys::split(&w, chain_tx::nft_ops::split::RESALE))?;
        need(split.shares.iter().map(|r| u32::from(r.bps)).sum::<u32>() == 10_000, 0x1001, 1)?;
        market::pay_shares(
            s,
            id,
            &asset,
            &split.shares.iter().collect::<Vec<_>>(),
            right + extra,
            10000,
            cx.block.height,
        )?;
    }
    if fee != 0 {
        let to = heir(s, &x.best_fee.recipient)?;
        money::debit(s, held_money::KIND, id, &asset, fee)?;
        money::credit(s, HolderKind::Principal, &to, &asset, fee)?;
    }
    if net != 0 {
        money::debit(s, held_money::KIND, id, &asset, net)?;
    }
    let surplus = pay_ranks(s, cx, u, &asset, net, key, ranks)?;
    if surplus != 0 {
        let p = heir(s, &a.pay_to)?;
        money::credit(s, HolderKind::Principal, &p, &asset, surplus)?;
    }
    let from = u.holder;
    let to = x.buyer;
    limit_ordinary(s, cx, &w, c, Some(&from), Some(&to), 1)?;
    let mut old = nft::Holder::read(s, &w, c, wr, &from)?;
    let mut new = nft::Holder::read(s, &w, c, wr, &to)?;
    old.dispose(1, now)?;
    new.acquire(1, now, x.price)?;
    old.write_class(s, &w, c, wr, &cl)?;
    new.write_class(s, &w, c, wr, &cl)?;
    cl.last_price = x.price;
    cl.high_price = cl.high_price.max(x.price);
    cl.low_price = if cl.low_price == 0 { x.price } else { cl.low_price.min(x.price) };
    cl.sale_count = cl.sale_count.saturating_add(1);
    cl.volume = cl.volume.saturating_add(x.price);
    typed::put(s, &keys::nft_class(&w, c), &cl)?;
    nft::leave(u, now);
    u.holder = to;
    u.acquired_ms = now;
    u.holder_count = u.holder_count.saturating_add(1);
    u.transfer_count = u.transfer_count.saturating_add(1);
    u.nonce = u.nonce.checked_add(1).ok_or(Fail::field(0x1008, 1))?;
    u.basis = x.price;
    u.last_price = x.price;
    u.high_price = u.high_price.max(x.price);
    u.sale_count = u.sale_count.saturating_add(1);
    u.last_sale_ms = now;
    let count = nft::class_quantity(c, 1);
    u.history_root = nft::event_root(&u.history_root, market::event::SOLD, now, &x.tx, &from, &to, count, x.price);
    if right + extra != 0 {
        u.history_root = nft::event_root(
            &u.history_root,
            market::event::RIGHT_PAID,
            now,
            &x.tx,
            &from,
            &ZERO32,
            count,
            right + extra,
        );
    }
    Ok(())
}
