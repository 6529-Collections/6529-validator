//! A paid claim reduces both the claimant's face and the corresponding
//! liability. A window refund leaves the escrow open. A pool refund can
//! never become a window refund again.
use super::*;

#[allow(clippy::too_many_arguments, reason = "A partial take identifies both the original payer and the class.")]
fn take(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, c: u8, of: &B32, q: u64, e: &mut Escrow) -> Result<(), Fail> {
    need(e.status == SETTLED, 0x388b, 2)?;
    let sk = stake_key(w, i, c, of);
    let mut st: Stake = load(s, &sk, 7)?;
    need(q > 0 && q <= st.qty, 0x1001, 5)?;
    let p = principal(s, of, 7)?;
    let rec = typed::get::<Principal, _>(s, &keys::principal(&p))?;
    let owner = address_word(&rec.anchor);
    let now = cx.block.time_ms;
    let wr = work(s, w)?;
    pot::fold(s, cx, w, c)?;
    let mut cl = class(s, w, c, 3)?;
    let numbered = cl.numbering != 1;
    need(!numbered || q <= 16, 0x1006, 5)?;
    let cov = e.cover(c)?;
    let unit_price = cov.weight;
    let amount = face(q, unit_price)?;
    let serial = if numbered { cl.minted.checked_add(1).ok_or(Fail::field(0x3402, 5))? } else { 0 };
    let mut holder = nft::Holder::read(s, w, c, &wr, &owner)?;
    let checkpoint = pot::stake_checkpoint(&holder.holding, q, cl.patron_index, cov.index)?;
    holder.acquire(q, now, unit_price)?;
    holder.holding.patron_checkpoint = checkpoint;
    cl.minted = cl.minted.checked_add(q).filter(|&n| n <= cl.cap).ok_or(Fail::field(0x3402, 5))?;
    if &p != of {
        limits::stake_return(s, w, c, of, &p, st.qty == q)?;
    }
    holder.write(s, w, c, &wr)?;
    typed::put(s, &keys::nft_class(w, c), &cl)?;
    if numbered {
        for n in serial..=cl.minted {
            let k = keys::unit(w, c, n);
            need(!exists(s, &k)?, 0x341a, 5)?;
            let history = nft::event_root(&ZERO32, nft::event::MINTED, now, cx.tx_id, of, &owner, n, unit_price);
            typed::put(
                s,
                &k,
                &Unit {
                    holder: owner,
                    status: Unit::HELD,
                    acquired_ms: now,
                    holder_count: 1,
                    basis: unit_price,
                    history_root: history,
                    mint_ref: *cx.tx_id,
                    ..Unit::default()
                },
            )?;
        }
    }
    roles::noted_issue(s, cx, w, c, q, serial, now, true)?;
    st.qty -= q;
    st.amount = st.amount.checked_sub(amount).ok_or(Fail::field(0x389d, 5))?;
    if st.qty == 0 {
        remove(s, &sk)?;
    } else {
        write(s, &sk, &st)?;
    }
    take_face(e, c, q, amount)?;
    e.save(s, w, i)?;
    event(s, cx, w, nft::event::MINTED, &p, &owner, q, amount)?;
    event(s, cx, w, 146, &p, &id(w, i), 3, q.into())
}

fn take_face(e: &mut Escrow, c: u8, q: u64, x: u128) -> Result<(), Fail> {
    let cov = e.cover_mut(c)?;
    cov.staked = cov.staked.checked_sub(q).ok_or(Fail::field(0x389d, 3))?;
    e.staked_face = e.staked_face.checked_sub(x).ok_or(Fail::field(0x389d, 3))?;
    Ok(())
}

fn charge(s: &mut dyn StateWrite, w: &B32, i: u8, a: &mut Account, e: &mut Escrow, x: u128) -> Result<u128, Fail> {
    let pool = e.status == REFUNDING;
    let (balance, owed) = if pool { (e.pool, e.outstanding) } else { (a.loose(), e.live(s, w, i)?) };
    need(x > 0 && x <= owed, 0x3884, 2)?;
    let n = ratio(balance, x, owed)?.min(x);
    if pool {
        e.pool -= n;
        e.outstanding -= x;
    } else {
        e.raised = e.raised.saturating_sub(x);
    }
    a.debit(s, w, i, n, pool)?;
    Ok(n)
}
fn credit(s: &mut dyn StateWrite, p: &B32, asset: &B32, n: u128) -> Result<(), Fail> {
    if n == 0 {
        return Ok(());
    }
    let h = heir(s, p)?;
    money::credit(s, HolderKind::Principal, &h, asset, n)?;
    Ok(())
}
fn kept(s: &dyn StateView, w: &B32, i: u8, e: &Escrow, u: &Unit) -> Result<bool, Fail> {
    Ok(e.keeps == 1 && u.state_index == machine::refund_edge(s, w, e.edge, i)?)
}

#[allow(clippy::too_many_arguments, reason = "Settle the serial against both the account and its outstanding claims.")]
fn keep_or_burn(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    i: u8,
    c: u8,
    serial: u64,
    a: &mut Account,
    e: &mut Escrow,
) -> Result<u128, Fail> {
    let k = keys::unit(w, c, serial);
    let mut unit = typed::get::<Unit, _>(s, &k)?;
    need(unit.status == Unit::HELD && unit.holder == cx.header.key_id, 0x341a, 6)?;
    need(!kept(s, w, i, e, &unit)?, 0x389c, 6)?;
    let weight = e.cover(c)?.weight;
    let mut payout = charge(s, w, i, a, e, weight)?;
    let n = payout;
    let liened = unit.flags & 8 != 0;
    if liened {
        payout = sales::payout(s, cx, &mut unit, &a.asset, n)?;
        typed::put(s, &k, &unit)?;
    }
    credit(s, &cx.header.principal, &a.asset, payout)?;
    if roles::fire_as(s, cx, w, c, serial, e.edge, &id(w, i))? {
        let cov = e.cover_mut(c)?;
        cov.refunded = cov.refunded.checked_add(1).ok_or(Fail::field(0x1006, 6))?;
    } else {
        // Only a kept unit may discharge its loans from the refund.
        // An unavailable edge makes this an ordinary burning refund.
        // Reject the entire overlay, including any tentative loan payouts.
        need(!liened, 0x341a, 6)?;
        accounts::burn(s, cx, w, c, 1, &[Value::Uint(serial.into())], 6)?;
    }
    Ok(n)
}

pub(in crate::handlers::beyond::fund) fn claim(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    f: Args<'_>,
    wr: &Work,
) -> Result<(), Fail> {
    let (i, c, mode, of, now) = (f.u(2), f.u(3), f.u(4), f.w(7), cx.block.time_ms);
    let (mut a, (mut e, cl, unit_price)) = payout_account(s, cx, w, i, |a| {
        let e = escrow(s, w, i)?;
        let cl = class(s, w, c, 3)?;
        need(a.kind == 2 && e.mode == if mode == 1 { UNITS } else { STAKES }, 0x3881, 2)?;
        need(bound(s, w, i, c)?, 0x388f, 3)?;
        let unit_price = e.cover(c)?.weight;
        if mode == 3 {
            need(wr.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        }
        Ok((e, cl, unit_price))
    })?;
    if mode == 3 {
        return take(s, cx, w, i, c, &of, f.t(5), &mut e);
    }
    if e.status == OPEN && e.due(s, w, now)? {
        settle(s, cx, w, i, REFUNDING)?;
        e = escrow(s, w, i)?;
        a = account(s, w, i)?;
    }
    let window = e.status == OPEN && e.any(s, w, now, 8)?;
    need(e.status == REFUNDING || window, 0x388b, 2)?;
    let p = if mode == 2 { heir(s, &of)? } else { cx.header.principal };
    let paid = if mode == 2 {
        let sk = stake_key(w, i, c, &of);
        let st: Stake = load(s, &sk, 7)?;
        let x = st.amount;
        let n = charge(s, w, i, &mut a, &mut e, x)?;
        need(cx.header.principal == p || !window && n == x, 0x1004, 7)?;
        credit(s, &p, &a.asset, n)?;
        limits::subscription(s, cx, w, c, &of, st.qty, true)?;
        take_face(&mut e, c, st.qty, x)?;
        remove(s, &sk)?;
        n
    } else {
        let q = accounts::qty(f, 5, &cl)?;
        pot::fold(s, cx, w, c)?;
        if e.keeps == 1 {
            let mut n = 0;
            for v in f.rows(6) {
                let serial = v.as_uint().ok_or(Fail::field(0x341a, 6))? as u64;
                n = plus(n, keep_or_burn(s, cx, w, i, c, serial, &mut a, &mut e)?)?;
            }
            n
        } else {
            let n = charge(s, w, i, &mut a, &mut e, face(q, unit_price)?)?;
            credit(s, &p, &a.asset, n)?;
            accounts::burn(s, cx, w, c, q, f.rows(6), 6)?;
            n
        }
    };
    need(paid >= f.n(8), 0x3884, 8)?;
    e.save(s, w, i)?;
    event(s, cx, w, 146, &p, &id(w, i), if window { 4 } else { mode.into() }, paid)
}

/// Called before the court burns its target. Pool liability is independent
/// of the additional obligation named by a revoke.
#[allow(
    clippy::too_many_arguments,
    reason = "The court supplies the complete refund target and original signed terms."
)]
pub fn refund_pay(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    index: u8,
    c: u8,
    serial: u64,
    to: &B32,
    q: u64,
    kind: u8,
    want: u128,
) -> Result<u128, Fail> {
    let cl = class(s, w, c, 2)?;
    let asset = home(&cl, &work(s, w)?);
    let uk = keys::unit(w, c, serial);
    let mut unit = if serial == 0 { Unit::default() } else { typed::get::<Unit, _>(s, &uk)? };
    let mut n = 0;
    let mut share = false;
    if let Some((i, mut e)) = covering(s, w, c)? {
        if e.mode == UNITS {
            let (mut a, ()) = payout_account(s, cx, w, i, |a| a.active(cx, &asset, 2))?;
            if e.status == OPEN && e.due(s, w, cx.block.time_ms)? {
                settle(s, cx, w, i, REFUNDING)?;
                e = escrow(s, w, i)?;
                a = account(s, w, i)?;
            }
            if kind == 5 {
                need(i == index && a.out & REVOKE != 0, 0x3881, 2)?;
                need(e.status != SETTLED, 0x3845, 2)?;
                share = true;
            }
            if (share || e.status == REFUNDING) && !kept(s, w, i, &e, &unit)? {
                let x = face(q, e.cover(c)?.weight)?;
                n = charge(s, w, i, &mut a, &mut e, x)?;
                if share {
                    need(n >= ratio(want, x, 10_000)?, 0x3845, 2)?;
                }
                e.save(s, w, i)?;
            }
        }
    }
    need(kind < 5 || share, 0x3881, 2)?;
    if (1..=4).contains(&kind) {
        let (mut a, ()) = payout_account(s, cx, w, index, |a| {
            need(a.out & REVOKE != 0, 0x3881, 2)?;
            if a.kind == 2 {
                let e = escrow(s, w, index)?;
                need(e.mode == BOND && e.status == OPEN, 0x3881, 2)?;
            }
            a.active(cx, &asset, 2)
        })?;
        need(want <= a.free(s, w, if a.class == c { q } else { 0 })?, 0x3845, 2)?;
        a.debit(s, w, index, want, false)?;
        n = plus(n, want)?;
    }
    let mut remainder = n;
    if unit.flags & 8 != 0 {
        remainder = sales::payout(s, cx, &mut unit, &asset, n)?;
        typed::put(s, &uk, &unit)?;
    }
    if remainder > 0 {
        let addr = word_address(to).ok_or(Fail::field(0x100f, 2))?;
        money::credit_unbound(s, &addr, &asset, remainder, cx.block.height)?;
    }
    event(s, cx, w, 155, cx.tx_id, to, index.into(), n)?;
    Ok(n)
}
