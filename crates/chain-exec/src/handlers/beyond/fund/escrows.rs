//! Settlement, release and claims all pass through the same open/closed
//! transition. A settlement can never enter a refund branch, or vice versa.
use super::*;
use crate::handlers::nft_rights::pot;
mod claims;
pub(super) use claims::claim;
pub use claims::refund_pay;

fn mask(k: &Condition) -> u32 {
    u32::from_be_bytes(k.reference[28..].try_into().expect("four bytes"))
}
impl Escrow {
    pub(in crate::handlers::beyond::fund) fn cover(&self, c: u8) -> Result<&Cover, Fail> {
        self.covers.iter().find(|r| r.class == c).ok_or(Fail::field(0x388f, 3))
    }
    fn cover_mut(&mut self, c: u8) -> Result<&mut Cover, Fail> {
        self.covers.iter_mut().find(|r| r.class == c).ok_or(Fail::field(0x388f, 3))
    }
    fn save(&self, s: &mut dyn StateWrite, w: &B32, i: u8) -> Result<(), Fail> {
        write(s, &key(ESCROW, w, i), self)
    }
    fn met(&self, s: &dyn StateView, w: &B32, now: u64, j: usize) -> Result<bool, Fail> {
        let k = &self.conditions[j];
        Ok(match k.kind {
            1 => self.met & (1 << j) != 0,
            2 => {
                let (index, at) = roles::work_state_at(s, w, now)?;
                state_matches(mask(k), index) && now >= at && now - at >= k.arg
            }
            3 => now >= k.arg,
            4 => self.raised >= self.min,
            6 => now >= self.end && self.raised < self.min,
            7 => !power(s, w, k.arg as u8, now)?,
            _ => return Err(ExecError::Invariant("unknown NFT escrow condition").into()),
        })
    }
    fn all(&self, s: &dyn StateView, w: &B32, now: u64, kind: u8) -> Result<(), Fail> {
        let mut seen = false;
        for (j, k) in self.conditions.iter().enumerate() {
            if k.uses & kind != 0 {
                seen = true;
                check(self.met(s, w, now, j)?, 0x388c, 2, j)?;
            }
        }
        need(kind != 1 || seen, 0x388e, 2)
    }
    fn any(&self, s: &dyn StateView, w: &B32, now: u64, kind: u8) -> Result<bool, Fail> {
        for (j, k) in self.conditions.iter().enumerate() {
            if k.uses & kind != 0 && self.met(s, w, now, j)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn due(&self, s: &dyn StateView, w: &B32, now: u64) -> Result<bool, Fail> {
        Ok((self.deadline != 0 && now >= self.deadline) || self.any(s, w, now, 4)?)
    }
    pub(super) fn blocked(&self, s: &dyn StateView, w: &B32, now: u64) -> Result<bool, Fail> {
        Ok(self.due(s, w, now)? || self.any(s, w, now, 8)?)
    }
    pub(super) fn within(&self, court: u128, more: u128) -> Result<bool, Fail> {
        Ok(plus(plus(self.drawn, court)?, more)? <= plus(self.bond, ratio(self.raised, self.advance.into(), 10_000)?)?)
    }
    fn live(&self, s: &dyn StateView, w: &B32, index: u8) -> Result<u128, Fail> {
        if self.mode == STAKES {
            return Ok(self.staked_face);
        }
        let mut total = 0;
        for cov in &self.covers {
            if bound(s, w, index, cov.class)? {
                let cl = class(s, w, cov.class, 3)?;
                let q = cl
                    .minted
                    .checked_sub(cl.burned)
                    .and_then(|x| x.checked_sub(cov.refunded))
                    .ok_or(Fail::field(0x388f, 3))?;
                total = plus(total, face(q, cov.weight)?)?;
            }
        }
        Ok(total)
    }
}
fn bound(s: &dyn StateView, w: &B32, i: u8, c: u8) -> Result<bool, Fail> {
    Ok(read::<Limits>(s, &limits_key(w, c))?.is_some_and(|l| l.proceeds == i))
}
pub(super) fn open(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>, wr: &Work) -> Result<(), Fail> {
    let (i, now) = (f.u(2), cx.block.time_ms);
    need(!account_exists(s, w, i)?, 0x3880, 2)?;
    let a = Account { kind: 2, asset: f.w(4), out: f.n(20) as u16 | 32, ..Account::terms(cx, f, 21) };
    a.active(cx, &a.asset, 4)?;
    let mut e = Escrow {
        mode: f.u(3),
        status: OPEN,
        deadline: f.t(5),
        release: f.u(7),
        to: f.w(8),
        draw_to: f.w(9),
        advance: f.n(10) as u16,
        bond_by: f.w(11),
        min: f.n(12),
        max: f.n(13),
        end: f.t(14),
        keeps: f.u(16),
        edge: f.u(17),
        on_settled: f.u(18),
        on_refunding: f.u(19),
        ..Escrow::default()
    };
    need(e.deadline > now || e.mode == BOND && e.deadline == 0, 0x100e, 5)?;
    need(e.mode != STAKES || e.end > now, 0x100e, 14)?;
    for (j, row) in f.rows(6).iter().enumerate() {
        let r = Args::new(row)?;
        let k = Condition { kind: r.u(1), uses: r.u(2), arg: r.t(3), reference: r.w(4) };
        if k.kind == 2 {
            let (valid, terminal) = machine::work_masks(s, w)?;
            check(mask(&k) & !valid == 0 && (k.uses != 4 || mask(&k) & !terminal == 0), 0x388c, 6, j)?;
        }
        e.conditions.push(k);
    }
    if e.release == 1 {
        principal(s, &e.to, 8)?;
    }
    if e.release == 2 {
        let target = read::<Account>(s, &key(ACCOUNT, w, e.to[31]))?;
        need(target.is_some_and(|v| v.kind != 2 && v.asset == a.asset), 0x3881, 8)?;
    }
    if e.draw_to != ZERO32 {
        principal(s, &e.draw_to, 9)?;
    }
    if e.bond_by != ZERO32 {
        principal(s, &e.bond_by, 11)?;
    }
    if e.mode != BOND {
        let k = mask_key(w);
        let mut covered = read::<B32>(s, &k)?.unwrap_or_default();
        for (j, row) in f.rows(15).iter().enumerate() {
            let x = Args::new(row)?;
            let c = x.u(1);
            let (byte, b) = bit(&mut covered, c);
            check(c > wr.class_count && *byte & b == 0, 0x388f, 15, j)?;
            *byte |= b;
            e.covers.push(Cover { class: c, weight: x.n(2), ..Cover::default() });
        }
        write(s, &k, &covered)?;
    }
    if e.keeps == 1 {
        machine::refund_edge(s, w, e.edge, i)?;
    }
    a.create(s, w, i)?;
    e.save(s, w, i)?;
    event(s, cx, w, 140, &cx.header.principal, &id(w, i), e.mode.into(), e.deadline.into())
}
pub(super) fn subscribe(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let (i, c, q, n, now, p) = (f.u(2), f.u(3), f.t(4), f.n(6), cx.block.time_ms, cx.header.principal);
    let mut a = account(s, w, i)?;
    let mut e = escrow(s, w, i)?;
    need(e.mode == STAKES, 0x3881, 2)?;
    need(e.status == OPEN && now < e.end && !e.blocked(s, w, now)?, 0x388b, 2)?;
    roles::checked_issue(s, cx, w, c, q, now, true)?;
    need(bound(s, w, i, c)?, 0x388f, 3)?;
    let cl = class(s, w, c, 3)?;
    a.active(cx, &f.w(5), 5)?;
    let cov = e.cover(c)?;
    need(cov.weight.checked_mul(q.into()) == Some(n), 0x389d, 6)?;
    need(e.max == 0 || n <= e.max.saturating_sub(e.staked_face), 0x3890, 6)?;
    need(q <= cl.cap.saturating_sub(cl.minted).saturating_sub(cov.staked), 0x3402, 4)?;
    let next = cov.staked + q;
    // NF9. A subscription takes its place at payment. A later claim or
    // refund cannot be trapped by a change in the subscriber's wallets.
    crate::handlers::nft_rights::gate::prepaid_signer(s, cx, &cl, 3)?;
    limits::subscription(s, cx, w, c, &p, q, false)?;
    a.deposit(s, w, i, &p, n)?;
    e.raised = plus(e.raised, n)?;
    e.staked_face = plus(e.staked_face, n)?;
    e.cover_mut(c)?.staked = next;
    let k = stake_key(w, i, c, &p);
    let mut st = read::<Stake>(s, &k)?.unwrap_or(Stake { made: now, ..Stake::default() });
    st.qty = st.qty.checked_add(q).ok_or(Fail::field(0x3402, 4))?;
    st.amount = plus(st.amount, n)?;
    write(s, &k, &st)?;
    e.save(s, w, i)?;
    event(s, cx, w, 141, &p, &id(w, i), c.into(), n)
}
pub(super) fn meet(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>, body: &Value) -> Result<(), Fail> {
    let (i, j) = (f.u(2), f.u(3));
    account(s, w, i)?;
    let mut e = escrow(s, w, i)?;
    need(e.status == OPEN, 0x388b, 2)?;
    let k = e.conditions.get(j as usize).filter(|k| k.kind == 1).ok_or(Fail::field(0x388c, 3))?;
    need(e.met & (1 << j) == 0, 0x100c, 3)?;
    authority::authorize(s, cx, w, authority::Who::Party(k.arg as u8), 0x1886, body, 5)?;
    e.met |= 1 << j;
    e.save(s, w, i)?;
    event(s, cx, w, 142, &cx.header.principal, &f.w(4), j.into(), 0)
}
pub(super) fn bond_or_draw(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>, bond: bool) -> Result<(), Fail> {
    let (i, n, now, p) = (f.u(2), f.n(4), cx.block.time_ms, cx.header.principal);
    let mut a = account(s, w, i)?;
    let mut e = escrow(s, w, i)?;
    need(e.status == OPEN && (now < e.deadline || bond && e.deadline == 0), 0x388b, 2)?;
    let who = if bond { e.bond_by } else { e.draw_to };
    need(who != ZERO32 && heir(s, &who)? == p, 0x1004, 2)?;
    a.active(cx, &f.w(3), 3)?;
    if bond {
        a.deposit(s, w, i, &p, n)?;
        e.bond = plus(e.bond, n)?;
    } else {
        need(!e.blocked(s, w, now)?, 0x388d, 2)?;
        need(!a.paused(s, w, now)?, 0x3883, 2)?;
        e.all(s, w, now, 2)?;
        need(e.within(a.court_paid, n)?, 0x3889, 4)?;
        a.send(s, w, i, &p, n, false)?;
        e.drawn = plus(e.drawn, n)?;
    }
    e.save(s, w, i)?;
    event(s, cx, w, if bond { 143 } else { 144 }, &p, &id(w, i), i.into(), n)
}

fn release(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, e: &Escrow, a: &mut Account, n: u128) -> Result<(), Fail> {
    if n == 0 {
        return Ok(());
    }
    match e.release {
        1 => a.send(s, w, i, &e.to, n, false),
        2 => {
            let target = e.to[31];
            let mut dst = account(s, w, target)?;
            dst.active(cx, &a.asset, 8)?;
            a.debit(s, w, i, n, false)?;
            dst.credit(s, w, target, n)
        }
        3 => {
            let split = typed::get::<typed::Split, _>(s, &keys::split(w, chain_tx::nft_ops::split::PRIMARY))?;
            let shares = split.shares.iter().collect::<Vec<_>>();
            need(!shares.is_empty(), 0x3881, 8)?;
            market::pay_shares(s, &id(w, i), &a.asset, &shares, n, 10_000, cx.block.height)?;
            a.paid_out = plus(a.paid_out, n)?;
            a.save(s, w, i)
        }
        _ => Err(Fail::field(0x3881, 2)),
    }
}

pub(super) fn settle(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, to: u8) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    let (mut a, mut e) = payout_account(s, cx, w, i, |a| {
        need(a.kind == 2, 0x3881, 2)?;
        escrow(s, w, i)
    })?;
    let target_ready = if e.release == 2 {
        let j = e.to[31];
        ordered(s, w, j, &account(s, w, j)?)?
    } else {
        true
    };
    let ref_id = id(w, i);
    if e.status == REFUNDING && to == REFUNDING {
        need(work(s, w)?.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        let n = a.loose();
        need(n > 0, 0x100c, 2)?;
        need(e.release == 2 && target_ready, 0x3885, 2)?;
        release(s, cx, w, i, &e, &mut a, n)?;
        return event(s, cx, w, 145, &cx.header.principal, &ref_id, 4, n);
    }
    need(e.status == OPEN, 0x388b, 2)?;
    if to == SETTLED {
        need(work(s, w)?.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        need(e.deadline == 0 || now < e.deadline, 0x388e, 2)?;
        need(!e.blocked(s, w, now)?, 0x388d, 2)?;
        e.all(s, w, now, 1)?;
        need(!a.paused(s, w, now)?, 0x3883, 2)?;
        need(target_ready, 0x3885, 2)?;
        if e.mode == STAKES {
            for cov in &mut e.covers {
                if bound(s, w, i, cov.class)? {
                    pot::fold(s, cx, w, cov.class)?;
                    cov.index = class(s, w, cov.class, 2)?.patron_index;
                }
            }
        }
    } else {
        need(e.due(s, w, now)?, 0x388e, 2)?;
        e.outstanding = e.live(s, w, i)?;
        e.pool = a.loose().min(e.outstanding);
        a.reserved = plus(a.reserved, e.pool)?;
    }
    let poster = a.loose().min(e.bond.saturating_sub(a.court_paid));
    a.send(s, w, i, &e.bond_by, poster, false)?;
    let released = if target_ready { a.loose() } else { 0 };
    release(s, cx, w, i, &e, &mut a, released)?;
    e.status = to;
    e.status_ms = now;
    a.save(s, w, i)?;
    e.save(s, w, i)?;
    let hook = if to == SETTLED { e.on_settled } else { e.on_refunding };
    let missed = hook != NONE && !roles::fire_as(s, cx, w, 0, 0, hook, &ref_id)?;
    event(s, cx, w, 145, &cx.header.principal, &ref_id, u64::from(to) | if missed { 128 } else { 0 }, released)
}
