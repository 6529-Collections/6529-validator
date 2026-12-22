//! Pledged, free, numbered units. Only explicit owner and lender actions
//! move funds or title. No clock item takes collateral.
use super::super::market;
use super::*;
use crate::{
    heirs, money,
    typed::{Principal, Split},
};
use chain_state::keys::HolderKind;
use chain_tx::{hash::word_address, nft_ops as no};
const LIEN: u16 = 0xe12e;
const FLAG: u16 = 1 << 3;
const DAY: u64 = 86400000;
const OFFERED: u8 = 1;
const ACTIVE: u8 = 2;
const CALLED: u8 = 3;
struct Lien {
    state: u8,
    asset: B32,
    principal: u128,
    repay: u128,
    cap: u128,
    term: u64,
    offer_end: u64,
    due: u64,
    window: u64,
    bps: u16,
    call: u64,
    call_end: u64,
    bind: B32,
    only: bool,
    round: u32,
}
impl Lien {
    fn encode(&self) -> Vec<u8> {
        let mut b = header(LIEN);
        b.push(self.state);
        b.extend(self.asset);
        for x in [self.principal, self.repay, self.cap] {
            b.extend(x.to_be_bytes())
        }
        for x in [self.term, self.offer_end, self.due, self.window] {
            b.extend(x.to_be_bytes())
        }
        b.extend(self.bps.to_be_bytes());
        b.extend(self.call.to_be_bytes());
        b.extend(self.call_end.to_be_bytes());
        b.extend(self.bind);
        b.push(self.only as u8);
        b.extend(self.round.to_be_bytes());
        b
    }
    fn decode(b: &[u8]) -> Result<Self, u16> {
        let mut r = read(b, LIEN)?;
        let l = Self {
            state: r.u8()?,
            asset: r.b32()?,
            principal: r.u128()?,
            repay: r.u128()?,
            cap: r.u128()?,
            term: r.u64()?,
            offer_end: r.u64()?,
            due: r.u64()?,
            window: r.u64()?,
            bps: r.u16()?,
            call: r.u64()?,
            call_end: r.u64()?,
            bind: r.b32()?,
            only: r.u8()? != 0,
            round: r.u32()?,
        };
        r.finish()?;
        if !matches!(l.state, 1..=3)
            || l.principal > l.repay
            || l.repay > l.cap
            || l.state == CALLED && l.call >= l.call_end
        {
            return Err(1);
        }
        Ok(l)
    }
}
fn active(s: &dyn StateView, p: &B32) -> Result<bool, Fail> {
    let person: Principal = typed::get(s, &keys::principal(p))?;
    Ok(person.kind == Principal::PERSON && person.status == Principal::ACTIVE)
}
fn bind(item: Item, w: &Work, u: &Unit) -> B32 {
    market::unit_bind(&market::work_bind(&item.work, w), item.class, item.serial, u)
}
fn event(cx: &Cx<'_>, u: &mut Unit, kind: u8, a: B32, b: B32, n: u64, v: u128) {
    u.history_root = nft::event_root(&u.history_root, kind, cx.block.time_ms, cx.tx_id, &a, &b, n, v);
}
fn pay(s: &mut dyn StateWrite, from: &B32, to: &B32, asset: &B32, amount: u128) -> Result<(), Fail> {
    require(money::balance(s, HolderKind::Principal, from, asset)? >= amount, 0x1007, 3)?;
    money::debit(s, HolderKind::Principal, from, asset, amount)?;
    money::credit(s, HolderKind::Principal, to, asset, amount)?;
    Ok(())
}
fn store(s: &mut dyn StateWrite, id: &B32, h: &Hold, l: &Lien, u: &Unit, ended: bool) -> Result<(), Fail> {
    typed::put(s, &keys::unit(&h.item.work, h.item.class, h.item.serial), u)?;
    save(s, &key(HOLD, id), (!ended).then(|| h.encode_kind(2)))?;
    save(s, &key(LIEN, id), (!ended).then(|| l.encode()))
}
fn offer(s: &mut dyn StateWrite, cx: &Cx<'_>, x: Offer) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let who = cx.header.principal;
    let p = Position::load(s, x.item, cx.header.key_id)?;
    let c = &p.class;
    let w = &p.work;
    require(x.asset == if c.pay_asset == ZERO32 { w.birth_currency } else { c.pay_asset }, 0x3491, 4)?;
    require(x.asset != ids::asset_fake6529() || x.asset == cx.params.currency_asset, 0x3411, 4)?;
    require(w.birth_currency != ids::asset_fake6529() || c.pay_asset == ZERO32, 0x34a0, 2)?;
    require((3600000..=365 * DAY).contains(&x.term), 0x3499, 8)?;
    require(t < x.offer_end && x.offer_end - t <= 30 * DAY, 0x3499, 9)?;
    require((DAY..=30 * DAY).contains(&x.window), 0x3499, 10)?;
    let party = if x.lender_kind == 2 {
        money::bound_to(s, &word_address(&x.lender).ok_or_else(corrupt)?)?.ok_or(Fail::field(0x3403, 13))?
    } else {
        x.lender
    };
    if party != ZERO32 {
        require(active(s, &party)?, 0x100f, 13)?;
        require(party != who, 0x3408, 13)?
    }
    p.check(cx, cx.header.key_id, 1, 0)?;
    let mut u = p.unit.ok_or(Fail::field(0x341a, 3))?;
    require(u.flags & Unit::PRIMARY_PENDING == 0, 0x3498, 3)?;
    require(u.vault_hash == ZERO32, 0x3481, 3)?;
    require(x.bind == bind(x.item, w, &u), 0x1001, 14)?;
    // Do not originate a loan whose sale economics this rehearsal cannot settle.
    require(
        c.patron_bps == 0 && c.sale_floor == 0 && c.gift_fee == 0 && c.resale.base < 3 && c.next_resale.base < 3,
        0x010a,
        2,
    )?;
    let id = ids::object_id(cx.tx_id, 0, 0x1740);
    require(get(s, &key(HOLD, &id))?.is_none(), 0x1003, 1)?;
    let h = Hold { owner: who, item: x.item, quantity: 1, party, votes: 0, reference: ZERO32, until: 0, made: t };
    let l = Lien {
        state: OFFERED,
        asset: x.asset,
        principal: x.principal,
        repay: x.repay,
        cap: x.cap,
        term: x.term,
        offer_end: x.offer_end,
        due: 0,
        window: x.window,
        bps: x.bps,
        call: 0,
        call_end: 0,
        bind: x.bind,
        only: party != ZERO32,
        round: 0,
    };
    u.flags |= FLAG;
    u.lock_ref = id;
    event(cx, &mut u, 67, who, id, x.item.class.into(), x.principal);
    store(s, &id, &h, &l, &u, false)
}
#[allow(clippy::too_many_arguments)]
fn take(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    h: &Hold,
    l: &Lien,
    w: &Work,
    c: &mut NftClass,
    u: &mut Unit,
    limit: u128,
) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let from = u.holder;
    let to = cx.header.key_id;
    require(from != to, 0x3408, 1)?;
    let amount = market::right(c, t, 1, l.principal, u.basis)?;
    require(amount <= limit, 0x349a, 4)?;
    if amount > 0 {
        let split: Split = typed::get(s, &keys::split(&h.item.work, no::split::RESALE))?;
        if split.shares.len() > 32 || split.shares.iter().map(|r| u32::from(r.bps)).sum::<u32>() != 10000 {
            return Err(corrupt().into());
        }
        let payer = &cx.header.principal;
        require(money::balance(s, HolderKind::Principal, payer, &l.asset)? >= amount, 0x1007, 4)?;
        money::debit(s, HolderKind::Principal, payer, &l.asset, amount)?;
        let mut rest = amount;
        for (i, share) in split.shares.iter().enumerate().rev() {
            if share.recipient_kind != 2 || word_address(&share.recipient).is_none() {
                return Err(corrupt().into());
            }
            let part = if i == 0 { rest } else { amount * u128::from(share.bps) / 10000 };
            rest -= part;
            if part != 0 {
                money::credit(s, HolderKind::Address, &share.recipient, &l.asset, part)?
            }
        }
    }
    let Item { work, class, .. } = h.item;
    let mut a = nft::Holder::read(s, &work, class, w, &from)?;
    let mut b = nft::Holder::read(s, &work, class, w, &to)?;
    a.dispose(1, t)?;
    b.acquire(1, t, l.principal)?;
    a.write_class(s, &work, class, w, c)?;
    b.write_class(s, &work, class, w, c)?;
    c.last_price = l.principal;
    c.high_price = c.high_price.max(l.principal);
    c.low_price = if c.low_price == 0 { l.principal } else { c.low_price.min(l.principal) };
    c.sale_count = c.sale_count.saturating_add(1);
    c.volume = c.volume.saturating_add(l.principal);
    typed::put(s, &keys::nft_class(&work, class), c)?;
    nft::leave(u, t);
    u.holder = to;
    u.acquired_ms = t;
    u.holder_count = u.holder_count.saturating_add(1);
    u.transfer_count = u.transfer_count.saturating_add(1);
    u.nonce = u.nonce.checked_add(1).ok_or_else(corrupt)?;
    u.basis = l.principal;
    u.last_price = l.principal;
    u.high_price = u.high_price.max(l.principal);
    u.sale_count = u.sale_count.saturating_add(1);
    u.last_sale_ms = t;
    let n = nft::class_quantity(class, 1);
    event(cx, u, market::event::SOLD, from, to, n, l.principal);
    if amount > 0 {
        event(cx, u, market::event::RIGHT_PAID, from, ZERO32, n, amount)
    }
    event(cx, u, 71, h.owner, cx.header.principal, class.into(), l.principal);
    Ok(())
}
pub(super) fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, op: Loan) -> Result<(), Fail> {
    let who = cx.header.principal;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    require(active(s, &who)? && money::bound_to(s, address)? == Some(who), 0x1004, 0)?;
    if let Loan::Offer(x) = op {
        return offer(s, cx, x);
    }
    let b = get(s, &key(HOLD, &id))?.ok_or(Fail::field(0x1002, 1))?;
    require(b.get(4) == Some(&2), 0x1002, 1)?;
    let mut h = Hold::decode(&b, 2).map_err(|_| corrupt())?;
    let mut l = Lien::decode(&get(s, &key(LIEN, &id))?.ok_or_else(corrupt)?).map_err(|_| corrupt())?;
    let t = cx.block.time_ms;
    let mut u: Unit = typed::get(s, &keys::unit(&h.item.work, h.item.class, h.item.serial))?;
    if u.status != Unit::HELD || u.lock_ref != id || u.flags & FLAG == 0 {
        return Err(corrupt().into());
    }
    let retired = l.asset == ids::asset_fake6529() && cx.params.currency_asset != l.asset;
    let mut o = chain_state::state::Overlay::new(&*s);
    let mut ended = false;
    match op {
        Loan::Offer(_) => return Err(corrupt().into()),
        Loan::Release(mode) => {
            require(heirs::acts_for(s, cx.params, &who, &h.owner)?, 0x1004, 1)?;
            require(if mode == 1 { l.state == OFFERED } else { retired }, 0x3497, 2)?;
            ended = true;
            event(cx, &mut u, 70, who, id, mode.into(), 0)
        }
        Loan::Fund { mode, pay: amount, min, round, bind: expected, max_right } => {
            let w = open_work(s, cx, &h.item.work)?;
            require(!retired, 0x3497, 2)?;
            let initial = mode == 1;
            require(
                if initial {
                    l.state == OFFERED && t < l.offer_end
                } else {
                    l.state == CALLED && l.call <= t && t < l.call_end
                },
                0x3497,
                2,
            )?;
            require(round == l.round, 0x1001, 5)?;
            require(amount == if initial { l.principal } else { l.repay }, 0x1001, 3)?;
            let owner = heirs::heir(s, &h.owner)?.0;
            if initial {
                require(active(s, &owner)?, 0x100f, 1)?
            }
            let payee = if initial { owner } else { heirs::heir(s, &h.party)?.0 };
            require(owner != who && payee != who, 0x3408, 1)?;
            if initial && l.only {
                require(heirs::acts_for(s, cx.params, &who, &h.party)?, 0x1004, 1)?
            }
            require(expected == bind(h.item, &w, &u), 0x1001, 6)?;
            if !initial {
                let bps = u128::from(l.bps) * u128::from(t - l.call) / u128::from(l.call_end - l.call);
                l.repay = (l.repay + l.repay * bps / 10000).min(l.cap);
                l.principal = amount;
            }
            require(l.repay >= min, 0x349b, 4)?;
            let class: NftClass = typed::get(s, &keys::nft_class(&h.item.work, h.item.class))?;
            require(market::right(&class, t, 1, amount, u.basis)? <= max_right, 0x349a, 7)?;
            l.due = t.checked_add(l.term).ok_or(Fail::field(0x1006, 1))?;
            l.round = l.round.checked_add(1).ok_or(Fail::field(0x1006, 1))?;
            pay(&mut o, &who, &payee, &l.asset, amount)?;
            l.only = false;
            l.call = 0;
            l.call_end = 0;
            l.state = ACTIVE;
            h.party = who;
            h.until = l.due;
            event(cx, &mut u, 68, who, id, l.round.into(), amount);
        }
        Loan::Settle { mode: 2, max_pay, .. } => {
            require(!retired && matches!(l.state, ACTIVE | CALLED), 0x3497, 2)?;
            require(max_pay >= l.repay, 0x34a1, 3)?;
            pay(&mut o, &who, &heirs::heir(s, &h.party)?.0, &l.asset, l.repay)?;
            ended = true;
            event(cx, &mut u, 70, who, id, 2, l.repay)
        }
        Loan::Settle { mode, max_right, .. } => {
            require(heirs::acts_for(s, cx.params, &who, &h.party)?, 0x1004, 1)?;
            let work = open_work(s, cx, &h.item.work)?;
            require(!retired, 0x3497, 2)?;
            if mode == 3 {
                require(l.state == ACTIVE && t >= l.due, 0x3497, 2)?;
                l.state = CALLED;
                l.call = t;
                l.call_end = t.checked_add(l.window).ok_or(Fail::field(0x1006, 1))?;
                event(cx, &mut u, 69, who, id, 0, l.call_end.into());
            } else {
                require(l.state == CALLED && t >= l.call_end, 0x3497, 2)?;
                let mut class: NftClass = typed::get(s, &keys::nft_class(&h.item.work, h.item.class))?;
                take(&mut o, cx, &h, &l, &work, &mut class, &mut u, max_right)?;
                ended = true;
            }
        }
    }
    if ended {
        u.flags &= !FLAG;
        u.lock_ref = ZERO32
    }
    store(&mut o, &id, &h, &l, &u, ended)?;
    for (k, v) in o.into_diff() {
        save(s, &k, v)?
    }
    Ok(())
}
