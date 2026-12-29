//! Pledged, free, numbered units. Only explicit owner and lender actions
//! move funds or title. No clock item takes collateral.
use super::super::market;
use super::*;
use crate::handlers::beyond::{court, fund};
use crate::{
    heirs, money,
    typed::{Principal, Split},
};
use chain_state::keys::HolderKind;
use chain_tx::{hash::word_address, nft_ops as no};
pub(super) mod settlement;
pub(in crate::handlers) use settlement::rebind;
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
fn offer(s: &mut dyn StateWrite, cx: &Cx<'_>, x: Offer, rank: Option<(B32, u8)>) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let who = cx.header.principal;
    let p = Position::custody(s, cx, x.item, cx.header.key_id)?;
    let c = &p.class;
    let w = &p.work;
    require(x.asset == if c.pay_asset == ZERO32 { w.birth_currency } else { c.pay_asset }, 0x3491, 4)?;
    require(x.asset != ids::asset_fake6529() || x.asset == cx.params.currency_asset, 0x3411, 4)?;
    require(w.birth_currency != ids::asset_fake6529() || c.pay_asset == ZERO32, 0x34a0, 2)?;
    // Only the offer consults the current limits. Funding, refinancing
    // and settlement use the term and window recorded on that offer.
    let r = &cx.params.rules;
    let registered = r.nft_agreement_settings();
    let (term, life, min_refi, max_refi) = if registered {
        (r.max_lien_ms, r.lien_offer_ms, r.min_refi_ms, r.max_refi_ms)
    } else {
        (365 * DAY, 30 * DAY, DAY, 30 * DAY)
    };
    require((3_600_000..=term).contains(&x.term), 0x3499, 8)?;
    require(t < x.offer_end && x.offer_end - t <= life, 0x3499, 9)?;
    require((min_refi..=max_refi).contains(&x.window), 0x3499, 10)?;
    let party = if x.lender_kind == 2 {
        money::bound_to(s, &word_address(&x.lender).ok_or_else(corrupt)?)?.ok_or(Fail::field(0x3403, 13))?
    } else {
        x.lender
    };
    if party != ZERO32 {
        require(active(s, &party)?, 0x100f, 13)?;
        require(party != who, 0x3408, 13)?
    }
    if chain_tx::actions::active(cx.params) {
        court::checked_leave(
            s,
            cx,
            &x.item.work,
            x.item.class,
            x.item.serial,
            &cx.header.key_id,
            1,
            t,
            if rank.is_some() { court::Leave::Encumber } else { court::Leave::List },
        )?;
    }
    if registered || rank.is_some() {
        require(w.status == Work::OPEN, 0x3410, 1)?;
        require(w.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        let binding = effective_binding(s, cx, &x.item.work, x.item.class, c)?;
        let locks = if rank.is_some() {
            // Ranked offers have their own sale checks for capped and gated units.
            let capped = super::identity::capped_trial(c, r);
            let gated = super::gate::enabled(c, r);
            require((binding == binding::FREE || capped || gated) && c.schedule_steps == 0, 0x348d, 2)?;
            !0x6b
        } else {
            // A holder must remain free to burn an identity-bound unit.
            // The first offer form also excludes other transfer restrictions.
            require(binding != binding::IDENTITY, 0x348d, 2)?;
            require(binding == binding::FREE && c.schedule_steps == 0, 0x349f, 2)?;
            Unit::LOCKS
        };
        let u = p.unit.as_ref().ok_or(Fail::field(0x341a, 3))?;
        require(u.holder == cx.header.key_id, 0x1004, 3)?;
        require(u.status == Unit::HELD && u.flags & (locks | Unit::UNPLACED) == 0, 0x341a, 3)?;
        require(u.seed_state != 1, 0x345d, 3)?;
    } else {
        p.check(cx, cx.header.key_id, 1, 0)?;
    }
    let mut u = p.unit.ok_or(Fail::field(0x341a, 3))?;
    require(u.flags & Unit::PRIMARY_PENDING == 0, 0x3498, 3)?;
    if chain_tx::actions::active(cx.params) && u.flags & FLAG == 0 {
        require(!fund::sale_pending(s, &x.item.work, x.item.class, x.item.serial)?, 0x389a, 3)?;
    }
    require(u.vault_hash == ZERO32, 0x3481, 3)?;
    require(x.bind == bind(x.item, w, &u), 0x1001, 14)?;
    // Every open loan must have a supported path to settlement.
    require(
        c.patron_bps == 0 && c.sale_floor == 0 && c.gift_fee == 0 && c.resale.base < 3 && c.next_resale.base < 3,
        0x010a,
        2,
    )?;
    let id = ids::object_id(cx.tx_id, 0, 0x1740);
    let hold = if registered_custody(cx) { keys::unit_hold(&id) } else { key(HOLD, &id) };
    require(get(s, &hold)?.is_none(), 0x1003, 1)?;
    let mut reference = ZERO32;
    if let Some((_, no_junior)) = rank {
        reference[31] = no_junior;
    }
    let h = Hold { owner: who, item: x.item, quantity: 1, party, votes: 0, reference, until: 0, made: t };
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
    let placed = rank.map(|(senior, _)| fund::register_rank(s, cx, &mut u, c, &id, &senior)).transpose()?;
    if rank.is_none() {
        u.flags |= FLAG;
        u.lock_ref = id;
    }
    event(cx, &mut u, 67, who, id, x.item.class.into(), x.principal);
    if let Some(n) = placed {
        event(cx, &mut u, 153, who, id, n, x.principal);
    }
    if chain_tx::actions::active(cx.params) {
        return settlement::start(s, cx, &id, &h, &l, &u);
    }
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
    _direct: bool,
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
    if chain_tx::actions::active(cx.params) && !_direct {
        // The exact split was paid above. Ownership stays locked until
        // the beneficiary proves the claim, even if it has a new wallet.
        return settlement::reserve(s, cx, &u.lock_ref, 6, amount);
    }
    convey(s, cx, h, l, w, c, u, amount)
}

#[allow(clippy::too_many_arguments)]
fn convey(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    h: &Hold,
    l: &Lien,
    w: &Work,
    c: &mut NftClass,
    u: &mut Unit,
    amount: u128,
) -> Result<(), Fail> {
    let from = u.holder;
    let to = cx.header.key_id;
    let t = cx.block.time_ms;
    let Item { work, class, .. } = h.item;
    if chain_tx::actions::active(cx.params) {
        super::pot::fold(s, cx, &work, class)?;
        *c = typed::get(s, &keys::nft_class(&work, class))?;
    }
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
    execute(s, cx, id, op, None)
}
pub(in crate::handlers) fn ranked(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, v: &Value) -> Result<(), Fail> {
    require(chain_tx::actions::active(cx.params), 0x010a, 0)?;
    let (id, op) = chain_tx::beyond::fund::ranked(code, v)?;
    let rank = if code == LIEN_SET {
        let f = v.as_struct().ok_or(Fail::field(0x010d, 0))?;
        (word(&f[14])?, uint(&f[15])?)
    } else {
        (ZERO32, 0)
    };
    execute(s, cx, id, op, Some(rank))
}
fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, op: Loan, rank: Option<(B32, u8)>) -> Result<(), Fail> {
    let who = cx.header.principal;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    require(active(s, &who)? && money::bound_to(s, address)? == Some(who), 0x1004, 0)?;
    if let Loan::Offer(x) = op {
        return offer(s, cx, x, rank);
    }
    let legacy = || -> Result<(Hold, Lien), Fail> {
        let b = get(s, &key(HOLD, &id))?.ok_or(Fail::field(0x1002, 1))?;
        require(b.get(4) == Some(&2), 0x1002, 1)?;
        let h = Hold::decode(&b, 2).map_err(|_| corrupt())?;
        let l = Lien::decode(&get(s, &key(LIEN, &id))?.ok_or_else(corrupt)?).map_err(|_| corrupt())?;
        Ok((h, l))
    };
    let (mut h, mut l) = if chain_tx::actions::active(cx.params) { settlement::load(s, cx, &id)? } else { legacy()? };
    let t = cx.block.time_ms;
    let mut u: Unit = typed::get(s, &keys::unit(&h.item.work, h.item.class, h.item.serial))?;
    let held = u.lock_ref == id;
    let held = if chain_tx::actions::active(cx.params) { fund::lien_live(s, &u, &id)? } else { held };
    if u.status != Unit::HELD || !held || u.flags & FLAG == 0 {
        return Err(corrupt().into());
    }
    let retired = l.asset == ids::asset_fake6529() && cx.params.currency_asset != l.asset;
    let mut o = chain_state::state::Overlay::new(&*s);
    let mut ended = false;
    // During a stop the accumulated delay includes its full declared
    // duration. Block new clock writes first. Repayment remains available.
    let loan_time = t;
    let loan_time = if chain_tx::actions::active(cx.params) {
        let item = h.item;
        let act = match &op {
            Loan::Fund { mode: 1, .. } => Some(court::Leave::Encumber),
            Loan::Fund { .. } | Loan::Settle { mode: 3, .. } => Some(court::Leave::LienClock),
            Loan::Settle { mode: 2, .. } => None,
            Loan::Settle { .. } => Some(court::Leave::DeliverLien),
            _ => None,
        };
        if let Some(a) = act {
            court::checked_leave(s, cx, &item.work, item.class, item.serial, &u.holder, 1, t, a)?;
        }
        t.saturating_sub(fund::held_ms(s, &id)?)
    } else {
        loan_time
    };
    match op {
        Loan::Offer(_) => return Err(corrupt().into()),
        Loan::Release(mode) => {
            require(heirs::acts_for(s, cx.params, &who, &h.owner)?, 0x1004, 1)?;
            require(if mode == 1 { l.state == OFFERED } else { retired }, 0x3497, 2)?;
            if chain_tx::actions::active(cx.params) {
                fund::release_sale(&mut o, cx, &mut u, &id)?;
            }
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
                    l.state == CALLED && l.call <= loan_time && loan_time < l.call_end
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
                let bps = u128::from(l.bps) * u128::from(loan_time - l.call) / u128::from(l.call_end - l.call);
                l.repay = (l.repay + l.repay * bps / 10000).min(l.cap);
                l.principal = amount;
            }
            require(l.repay >= min, 0x349b, 4)?;
            let class: NftClass = typed::get(s, &keys::nft_class(&h.item.work, h.item.class))?;
            let gross = amount;
            let gross = if chain_tx::actions::active(cx.params) {
                let i = h.item;
                let cap = fund::senior_cap(s, &u, &id, !initial)?;
                market::lien_check(s, cx, &i.work, i.class, &u, &cx.header.key_id, amount, false)?;
                let mut preview = chain_state::state::Overlay::new(s);
                fund::limit_ordinary(&mut preview, cx, &i.work, i.class, Some(&u.holder), Some(&cx.header.key_id), 1)?;
                amount.checked_add(cap).ok_or(Fail::field(0x1006, 7))?
            } else {
                gross
            };
            require(market::right(&class, t, 1, gross, u.basis)? <= max_right, 0x349a, 7)?;
            l.due = loan_time.checked_add(l.term).ok_or(Fail::field(0x1006, 1))?;
            l.round = l.round.checked_add(1).ok_or(Fail::field(0x1006, 1))?;
            if chain_tx::actions::active(cx.params) {
                settlement::reserve(&mut o, cx, &id, if initial { 3 } else { 4 }, amount)?;
            } else {
                pay(&mut o, &who, &payee, &l.asset, amount)?;
            }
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
            if chain_tx::actions::active(cx.params) {
                settlement::reserve(&mut o, cx, &id, 5, l.repay)?;
                fund::release_sale(&mut o, cx, &mut u, &id)?;
            } else {
                pay(&mut o, &who, &heirs::heir(s, &h.party)?.0, &l.asset, l.repay)?;
            }
            ended = true;
            event(cx, &mut u, 70, who, id, 2, l.repay)
        }
        Loan::Settle { mode, max_right, max_pay: _max_pay } => {
            require(heirs::acts_for(s, cx.params, &who, &h.party)?, 0x1004, 1)?;
            let work = open_work(s, cx, &h.item.work)?;
            require(!retired, 0x3497, 2)?;
            if mode == 3 {
                require(l.state == ACTIVE && loan_time >= l.due, 0x3497, 2)?;
                l.state = CALLED;
                l.call = loan_time;
                l.call_end = loan_time.checked_add(l.window).ok_or(Fail::field(0x1006, 1))?;
                event(cx, &mut u, 69, who, id, 0, l.call_end.into());
            } else {
                require(l.state == CALLED && loan_time >= l.call_end, 0x3497, 2)?;
                if chain_tx::actions::active(cx.params) {
                    if rank.is_some() {
                        let capital = fund::buy_out(&mut o, cx, &mut u, &id, &l.asset, _max_pay)?;
                        l.principal = l.principal.checked_add(capital).ok_or(Fail::field(0x1006, 3))?;
                        fund::limit_ordinary(
                            &mut o,
                            cx,
                            &h.item.work,
                            h.item.class,
                            Some(&u.holder),
                            Some(&cx.header.key_id),
                            1,
                        )?;
                    } else {
                        require(fund::sole(&o, &u, &id)?, 0x389a, 1)?;
                        fund::prepare_take(&mut o, cx, &mut u, &id)?;
                    }
                    market::lien_check(&o, cx, &h.item.work, h.item.class, &u, &cx.header.key_id, l.principal, true)?;
                }
                let mut class: NftClass = typed::get(s, &keys::nft_class(&h.item.work, h.item.class))?;
                take(&mut o, cx, &h, &l, &work, &mut class, &mut u, max_right, rank.is_some())?;
                ended = true;
            }
        }
    }
    if chain_tx::actions::active(cx.params) {
        settlement::finish(&mut o, cx, &id, &h, &l, &mut u, ended)?;
        for (k, v) in o.into_diff() {
            save(s, &k, v)?
        }
        return Ok(());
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
