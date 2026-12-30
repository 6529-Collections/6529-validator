//! The issue and transfer ledgers are keyed by principal, even though the
//! underlying NF1 holdings live at addresses. Include untaken stakes and
//! quantities that could come back to the payer.
use super::*;

pub fn limited(s: &dyn StateView, w: &B32, c: u8) -> Result<(bool, bool), Fail> {
    let l = read::<Limits>(s, &limits_key(w, c))?;
    Ok((l.as_ref().is_some_and(|v| v.consenter != ZERO32 || v.max_holders != 0), l.is_some()))
}
pub fn notice(s: &dyn StateView, w: &B32, c: u8) -> Result<u64, Fail> {
    Ok(load::<Limits>(s, &limits_key(w, c), 2)?.notice)
}
pub(super) fn covering(s: &dyn StateView, w: &B32, c: u8) -> Result<Option<(u8, Escrow)>, Fail> {
    let Some(l) = read::<Limits>(s, &limits_key(w, c))? else { return Ok(None) };
    if l.proceeds == 0 {
        return Ok(None);
    }
    Ok(read(s, &key(ESCROW, w, l.proceeds))?.map(|e| (l.proceeds, e)))
}
pub fn stake_count(s: &dyn StateView, w: &B32, c: u8) -> Result<Option<u64>, Fail> {
    if let Some((_, e)) = covering(s, w, c)? {
        if e.mode == STAKES {
            return Ok(Some(if e.status == SETTLED { e.cover(c)?.staked } else { 0 }));
        }
    }
    Ok(None)
}
pub fn sold_not_taken(s: &dyn StateView, w: &B32, c: u8) -> Result<u64, Fail> {
    Ok(stake_count(s, w, c)?.unwrap_or_default())
}
fn dates(w: &B32, c: u8) -> Key {
    keys::KeyBuilder::new(0x1b47).b32(&market::class_id(w, c)).build()
}
pub fn draft_refused(s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
    let count = work(s, w)?.class_count;
    for c in 1..=count {
        let k = limits_key(w, c);
        if let Some(l) = read::<Limits>(s, &k)? {
            if l.feeder != 0 {
                remove(s, &dates(w, c))?;
            }
            remove(s, &k)?;
        }
    }
    // Account, WorkEscrow, CoverMask and the opening list are permanent
    // terms, even if the draft is subsequently refused.
    Ok(())
}
pub fn accept(s: &dyn StateView, w: &B32, _now: u64) -> Result<(), Fail> {
    let wr = work(s, w)?;
    for c in 1..=wr.class_count {
        if let Some((_, e)) = covering(s, w, c)? {
            e.cover(c)?;
        }
    }
    Ok(())
}
pub(super) fn bit(mask: &mut B32, c: u8) -> (&mut u8, u8) {
    (&mut mask[31 - usize::from(c / 8)], 1u8 << (c % 8))
}
pub fn class_created(s: &mut dyn StateWrite, _cx: &Cx, w: &B32, c: u8) -> Result<(), Fail> {
    let mut mask = read::<B32>(s, &mask_key(w))?.unwrap_or_default();
    let (byte, b) = bit(&mut mask, c);
    need(*byte & b == 0, 0x388f, 72)
}
pub fn renew_to(s: &mut dyn StateWrite, cx: &Cx, w: &B32, c: u8, index: u8) -> Result<(), Fail> {
    let a = account(s, w, index)?;
    need(a.kind == 1, 0x3881, 2)?;
    a.active(cx, &home(&class(s, w, c, 2)?, &work(s, w)?), 2)
}
pub fn class_limits(s: &mut dyn StateWrite, cx: &Cx, w: &B32, c: u8, fields: &[Value]) -> Result<bool, Fail> {
    need(fields.len() == 12, 0x010d, 64)?;
    let f = Args(fields);
    let mut cl = class(s, w, c, 2)?;
    let mut l = Limits {
        max_holders: f.n(1) as u32,
        per: f.t(2),
        lot: f.t(3),
        max_buyers: f.n(5) as u32,
        control: f.rows(6).iter().map(|v| v.as_uint().unwrap_or_default() as u16).collect(),
        moved_limit: f.t(7),
        consenter: f.w(8),
        proceeds: f.u(9),
        feeder: f.u(10),
        notice: f.t(11),
        ..Limits::default()
    };
    for row in f.rows(12) {
        let r = Args::new(row)?;
        l.categories.push(Category { tag: r.u(1), max: r.n(2) as u32, count: 0 })
    }
    if l.consenter != ZERO32 {
        principal(s, &l.consenter, 71)?;
    }
    if cl.decision_id != ZERO32 {
        need(l.max_holders == 0, 0x384e, 64)?;
        need(l.consenter == ZERO32, 0x384e, 71)?;
    }
    let asset = home(&cl, &work(s, w)?);
    if l.feeder != 0 {
        let feeder = read::<Account>(s, &key(ACCOUNT, w, l.feeder))?;
        need(feeder.is_some_and(|a| a.out & ORDERED != 0 && a.asset == asset), 0x3898, 73)?;
        write(s, &dates(w, c), &Dates::default())?;
    }
    let k = mask_key(w);
    let mut mask = read::<B32>(s, &k)?.unwrap_or_default();
    let (byte, b) = bit(&mut mask, c);
    if *byte & b != 0 {
        let e = read::<Escrow>(s, &key(ESCROW, w, l.proceeds))?.ok_or(Fail::field(0x388f, 72))?;
        need(e.covers.iter().any(|r| r.class == c), 0x388f, 72)?;
        if e.status != OPEN {
            l.proceeds = 0
        }
        *byte &= !b;
        write(s, &k, &mask)?;
    }
    if l.proceeds != 0 {
        let a = read::<Account>(s, &key(ACCOUNT, w, l.proceeds))?.ok_or(Fail::field(0x3882, 72))?;
        a.active(cx, &asset, 72)?;
        need(a.kind != 3, 0x388f, 72)?;
        if a.kind == 2 {
            let e = escrow(s, w, l.proceeds)?;
            let cov = e.covers.iter().find(|r| r.class == c).ok_or(Fail::field(0x388f, 72))?;
            need(e.status == OPEN && e.mode != BOND, 0x388f, 72)?;
            if e.mode == UNITS {
                need(cl.supply_rule == 2 && cl.sale_handler == 1 && cl.price == cov.weight, 0x388f, 72)?;
                if e.keeps != 0 {
                    need(matches!(cl.numbering, 2 | 3), 0x388f, 72)?;
                    machine::refund_edge(s, w, e.edge, l.proceeds)?;
                }
            } else {
                use roles::records as life;
                let terms = life::load::<life::ClassLife>(s, &life::class_life(w, c))?;
                need(
                    cl.supply_rule == 1
                        && cl.sale_handler == 0
                        && cl.cap > 0
                        && !terms.is_some_and(|t| t.seats != 0 || t.period_ms != 0),
                    0x388f,
                    72,
                )?;
            }
        }
    }
    if l.max_holders == 0
        && l.per == 0
        && l.lot == 0
        && f.n(4) == 0
        && l.max_buyers == 0
        && l.control.is_empty()
        && l.moved_limit == 0
        && l.consenter == ZERO32
        && l.proceeds == 0
        && l.feeder == 0
        && l.categories.is_empty()
    {
        return Ok(false);
    }
    cl.per_identity_cap = f.t(4);
    typed::put(s, &keys::nft_class(w, c), &cl)?;
    write(s, &limits_key(w, c), &l)?;
    Ok(true)
}

fn person_key(kind: u16, w: &B32, c: u8, p: &B32) -> Key {
    keys::KeyBuilder::new(kind).b32(w).u8(c).b32(p).build()
}
fn ledger(s: &dyn StateView, w: &B32, c: u8, p: &B32, l: &Limits) -> Result<(u64, Minted, Crossing), Fail> {
    let m = read::<Minted>(s, &person_key(0x1b45, w, c, p))?.unwrap_or_default();
    let k = read::<Crossing>(s, &person_key(0x1b46, w, c, p))?.unwrap_or_default();
    let pending = read::<u64>(s, &person_key(0x1b4e, w, c, p))?.unwrap_or_default();
    let mut q = m.open.checked_add(pending).ok_or(Fail::field(0x1006, 2))?;
    if l.proceeds != 0 {
        if let Some(stake) = read::<Stake>(s, &stake_key(w, l.proceeds, c, p))? {
            q = q.checked_add(stake.qty).ok_or(Fail::field(0x1006, 2))?;
        }
    }
    let pr = typed::get::<Principal, _>(s, &keys::principal(p))?;
    for i in 0..pr.wallets.max(1) {
        let addr = if pr.wallets <= 1 {
            pr.anchor
        } else {
            typed::get::<typed::BoundAt, _>(s, &keys::bound_at(p, i))?.address
        };
        let h = typed::get::<typed::Holding, _>(s, &keys::holding(w, c, &address_word(&addr)))?;
        q = q.checked_add(h.quantity).ok_or(Fail::field(0x1006, 2))?;
    }
    Ok((q, m, k))
}
fn category(l: &mut Limits, tag: u8, add: bool) -> Result<(), Fail> {
    if let Some(cat) = l.categories.iter_mut().find(|cat| cat.tag == tag) {
        if add {
            need(cat.count < cat.max, 0x3899, 9)?;
            cat.count += 1
        } else {
            cat.count = cat.count.checked_sub(1).ok_or(Fail::field(0x3899, 9))?;
        }
    }
    Ok(())
}
#[derive(Clone, Copy, PartialEq)]
enum Change {
    Issue,
    Move,
    Recover,
    Burn,
    Refund,
}
#[allow(clippy::too_many_arguments, reason = "The issue and transfer checks share all class and buyer inputs.")]
fn acquire(
    s: &mut dyn StateWrite,
    now: u64,
    w: &B32,
    c: u8,
    p: &B32,
    q: u64,
    how: Change,
    l: &mut Limits,
) -> Result<(), Fail> {
    let cl = class(s, w, c, 2)?;
    let (old, mut m, k) = ledger(s, w, c, p, l)?;
    let new = old.checked_add(q).ok_or(Fail::field(0x3894, 2))?;
    if how == Change::Issue {
        let mk = person_key(0x1b45, w, c, p);
        if !exists(s, &mk)? {
            need(l.max_buyers == 0 || l.buyers < l.max_buyers, 0x3895, 2)?;
            l.buyers = l.buyers.checked_add(1).ok_or(Fail::field(0x3895, 2))?;
        }
        m.count = m.count.checked_add(q).ok_or(Fail::field(0x3895, 2))?;
        need(cl.per_identity_cap == 0 || m.count <= cl.per_identity_cap, 0x3895, 2)?;
        write(s, &mk, &m)?;
    }
    if old == 0 {
        need(how == Change::Recover || l.max_holders == 0 || l.holders < l.max_holders, 0x3893, 2)?;
        category(l, k.tag, true)?;
        l.holders = l.holders.checked_add(1).ok_or(Fail::field(0x3893, 2))?;
    }
    need((l.per == 0 || new <= l.per) && new >= l.lot, 0x3894, 2)?;
    let current = now < k.until;
    if !l.control.is_empty() {
        let base = if cl.cap != 0 { cl.cap } else { supply(s, w, c)? };
        for &bps in &l.control {
            let threshold = (u128::from(base) * u128::from(bps)).div_ceil(10_000) as u64;
            need(old >= threshold || threshold > new || current && k.max >= new, 0x3896, 2)?;
        }
    }
    if how == Change::Move && l.moved_limit != 0 {
        l.moved = l.moved.checked_add(q).ok_or(Fail::field(0x3896, 2))?;
        need(l.moved <= l.moved_limit || current && k.over == 1, 0x3896, 2)?;
    }
    Ok(())
}
fn dispose(s: &mut dyn StateWrite, w: &B32, c: u8, p: &B32, q: u64, how: Change, l: &mut Limits) -> Result<(), Fail> {
    let (old, mut m, k) = ledger(s, w, c, p, l)?;
    let new = old.checked_sub(q).ok_or(Fail::field(0x3405, 2))?;
    if how == Change::Move {
        need(new == 0 || new >= l.lot, 0x3894, 2)?;
    }
    if new == 0 {
        category(l, k.tag, false)?;
        l.holders = l.holders.checked_sub(1).ok_or(Fail::field(0x3893, 2))?;
    }
    if how == Change::Refund {
        m.count = m.count.checked_sub(q).ok_or(Fail::field(0x3895, 2))?;
        write(s, &person_key(0x1b45, w, c, p), &m)?;
    }
    Ok(())
}
pub(super) fn subscription(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    p: &B32,
    q: u64,
    refund: bool,
) -> Result<(), Fail> {
    let k = limits_key(w, c);
    let mut l = load::<Limits>(s, &k, 2)?;
    if refund {
        dispose(s, w, c, p, q, Change::Refund, &mut l)?
    } else {
        acquire(s, cx.block.time_ms, w, c, p, q, Change::Issue, &mut l)?
    }
    write(s, &k, &l)
}
#[allow(clippy::too_many_arguments, reason = "Ownership changes use both optional endpoints and the kind of transfer.")]
fn adjust(
    s: &mut dyn StateWrite,
    now: u64,
    w: &B32,
    c: u8,
    from: Option<&B32>,
    to: Option<&B32>,
    q: u64,
    how: Change,
) -> Result<(), Fail> {
    let k = limits_key(w, c);
    let Some(mut l) = read::<Limits>(s, &k)? else { return Ok(()) };
    let src = from.map(|a| wallet_owner(s, a)).transpose()?;
    let dst = to.map(|a| wallet_owner(s, a)).transpose()?;
    if src == dst {
        return Ok(());
    }
    if let Some(p) = src {
        dispose(s, w, c, &p, q, how, &mut l)?
    }
    if let Some(p) = dst {
        acquire(s, now, w, c, &p, q, how, &mut l)?
    }
    write(s, &k, &l)
}
pub fn limit_recover(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    from: &B32,
    to: Option<&B32>,
    q: u64,
) -> Result<(), Fail> {
    adjust(s, cx.block.time_ms, w, c, Some(from), to, q, Change::Recover)
}
pub fn limit_ordinary(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    from: Option<&B32>,
    to: Option<&B32>,
    q: u64,
) -> Result<(), Fail> {
    if exists(s, &limits_key(w, c))? {
        cx.meter.add(if from.is_none() { 4000 } else { 3000 })?;
    }
    limit_ordinary_at(s, cx.block.time_ms, w, c, from, to, q)
}
pub fn limit_ordinary_at(
    s: &mut dyn StateWrite,
    now: u64,
    w: &B32,
    c: u8,
    from: Option<&B32>,
    to: Option<&B32>,
    q: u64,
) -> Result<(), Fail> {
    let how = if from.is_none() {
        Change::Issue
    } else if to.is_some() {
        Change::Move
    } else {
        Change::Burn
    };
    adjust(s, now, w, c, from, to, q, how)
}
/// A fresh issue by receipt counts against its payer until acceptance.
/// An unplaced unit already belongs to its sender. A collective return
/// burns, so its signer never reserves a purchaser or holder place.
/// NF1 takes a transfer out of Holding while it travels. Track the return
/// capacity in PendingTransferQuantity, keeping Minted for issues only.
pub fn receipt_open(s: &mut dyn StateWrite, cx: &Cx, r: &typed::Receipt, reissue: bool) -> Result<(), Fail> {
    let (w, c, q) = (&r.work_id, r.class_index, r.quantity);
    let lk = limits_key(w, c);
    let Some(mut l) = read::<Limits>(s, &lk)? else { return Ok(()) };
    if r.origin == 3 {
        return Ok(());
    }
    let issue = r.origin == typed::Receipt::MINT;
    cx.meter.add(if issue && !reissue { 4000 } else { 3000 })?;
    let p = wallet_owner(s, &r.sender)?;
    if issue {
        if !reissue {
            acquire(s, cx.block.time_ms, w, c, &p, q, Change::Issue, &mut l)?;
            write(s, &lk, &l)?;
        }
        let k = person_key(0x1b45, w, c, &p);
        let mut m = load::<Minted>(s, &k, 2)?;
        m.open = m.open.checked_add(q).ok_or(Fail::field(0x3895, 2))?;
        need(m.open <= m.count, 0x3895, 2)?;
        write(s, &k, &m)
    } else {
        need(r.origin == typed::Receipt::TRANSFER, 0x010d, 2)?;
        let k = person_key(0x1b4e, w, c, &p);
        let n = read::<u64>(s, &k)?.unwrap_or_default().checked_add(q).ok_or(Fail::field(0x3894, 2))?;
        write(s, &k, &n)
    }
}

/// Before NF1 updates the holdings. Release the sender first, so the
/// last holder can deliver to a new one when there is no other room.
pub fn receipt_settle(s: &mut dyn StateWrite, now: u64, r: &typed::Receipt, back: bool) -> Result<(), Fail> {
    let (w, c, q) = (&r.work_id, r.class_index, r.quantity);
    let lk = limits_key(w, c);
    let Some(mut l) = read::<Limits>(s, &lk)? else { return Ok(()) };
    let dst = if back { None } else { Some(wallet_owner(s, &r.recipient)?) };
    let transfer = r.origin == typed::Receipt::TRANSFER;
    if r.origin != 3 {
        let p = wallet_owner(s, &r.sender)?;
        let same = dst == Some(p);
        if !back && !same {
            dispose(s, w, c, &p, q, if transfer { Change::Move } else { Change::Refund }, &mut l)?;
        }
        if transfer {
            let k = person_key(0x1b4e, w, c, &p);
            let n = load::<u64>(s, &k, 2)?.checked_sub(q).ok_or(Fail::field(0x3894, 2))?;
            if n == 0 {
                remove(s, &k)?
            } else {
                write(s, &k, &n)?
            }
        } else {
            need(r.origin == typed::Receipt::MINT, 0x010d, 2)?;
            let k = person_key(0x1b45, w, c, &p);
            let mut m = load::<Minted>(s, &k, 2)?;
            m.open = m.open.checked_sub(q).ok_or(Fail::field(0x3895, 2))?;
            write(s, &k, &m)?;
        }
        if same {
            return Ok(());
        }
    }
    if let Some(p) = dst {
        acquire(s, now, w, c, &p, q, if transfer { Change::Move } else { Change::Issue }, &mut l)?;
        write(s, &lk, &l)?;
    }
    Ok(())
}

pub fn check_ordinary(s: &dyn StateView, cx: &Cx, w: &B32, c: u8, code: u16) -> Result<(), Fail> {
    if let Some((_, e)) = covering(s, w, c)? {
        if code == 0x1408 {
            // Price collection by the escrow is the only permitted mint route.
            need(e.mode == UNITS, 0x3891, 2)?;
            need(e.status == OPEN && !e.blocked(s, w, cx.block.time_ms)?, 0x388b, 2)?;
            return Err(Fail::field(0x3891, 2));
        }
        if code == 0x140a && e.mode == UNITS {
            need(e.status != REFUNDING, 0x388d, 2)?;
        }
    }
    Ok(())
}

pub(super) fn consent(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let c = f.u(2);
    class(s, w, c, 2)?;
    let lk = limits_key(w, c);
    let mut l = read::<Limits>(s, &lk)?.ok_or(Fail::field(0x3881, 2))?;
    need(l.consenter != ZERO32, 0x3881, 2)?;
    need(heir(s, &l.consenter)? == cx.header.principal, 0x1004, 2)?;
    let mut p = ZERO32;
    if f.u(3) == 2 {
        l.moved = 0;
    } else {
        p = if f.u(4) == 1 {
            principal(s, &f.w(5), 5)?
        } else {
            wallet_owner(s, &f.w(5)).map_err(|e| match e {
                Fail::Rule(_) => Fail::field(0x3403, 5),
                _ => e,
            })?
        };
        let k = person_key(0x1b46, w, c, &p);
        let (q, _, mut x) = ledger(s, w, c, &p, &l)?;
        if f.u(3) == 1 {
            x.max = f.t(6);
            x.over = f.u(7);
            x.until = f.t(8);
            x.by = cx.header.principal;
            need(x.max == 0 && x.over == 0 || x.until > cx.block.time_ms, 0x100e, 8)?;
        } else {
            let tag = f.u(9);
            if q != 0 && x.tag != tag {
                category(&mut l, x.tag, false)?;
                category(&mut l, tag, true)?;
            }
            x.tag = tag;
        }
        if x.tag == 0 && x.max == 0 && x.over == 0 {
            if exists(s, &k)? {
                remove(s, &k)?;
            }
        } else {
            write(s, &k, &x)?;
        }
    }
    write(s, &lk, &l)?;
    event(s, cx, w, 150, &cx.header.principal, &p, c.into(), if f.u(3) == 3 { f.n(9) } else { f.n(6) })
}
pub(super) fn stake_return(s: &mut dyn StateWrite, w: &B32, c: u8, of: &B32, to: &B32, last: bool) -> Result<(), Fail> {
    let k = limits_key(w, c);
    let mut l = load::<Limits>(s, &k, 3)?;
    let (old, _, tag) = ledger(s, w, c, of, &l)?;
    let (new, _, dest) = ledger(s, w, c, to, &l)?;
    if last && old == load::<Stake>(s, &stake_key(w, l.proceeds, c, of), 7)?.qty {
        category(&mut l, tag.tag, false)?;
        l.holders = l.holders.checked_sub(1).ok_or(Fail::field(0x3893, 3))?;
    }
    if new == 0 {
        if let Some(t) = l.categories.iter_mut().find(|r| r.tag == dest.tag) {
            t.count = t.count.checked_add(1).ok_or(Fail::field(0x3899, 3))?;
        }
        l.holders = l.holders.checked_add(1).ok_or(Fail::field(0x3893, 3))?;
    }
    write(s, &k, &l)
}
pub fn mint_proceeds(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    q: u64,
    asset: &B32,
    amount: u128,
) -> Result<bool, Fail> {
    let Some(l) = read::<Limits>(s, &limits_key(w, c))? else { return Ok(false) };
    let i = l.proceeds;
    if i == 0 {
        return Ok(false);
    }
    let mut a = account(s, w, i)?;
    a.active(cx, asset, 2)?;
    if a.kind == 2 {
        let mut e = escrow(s, w, i)?;
        need(e.mode == UNITS, 0x3891, 2)?;
        need(e.status == OPEN && !e.blocked(s, w, cx.block.time_ms)?, 0x388b, 2)?;
        need(amount > 0 && e.cover(c)?.weight.checked_mul(q.into()) == Some(amount), 0x3891, 2)?;
        e.raised = plus(e.raised, amount)?;
        write(s, &key(ESCROW, w, i), &e)?;
    }
    if amount > 0 {
        a.deposit(s, w, i, &cx.header.principal, amount)?;
    }
    Ok(true)
}
