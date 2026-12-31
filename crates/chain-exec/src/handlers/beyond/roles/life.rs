//! Count live seats from stored dates, without a timer or a settlement transaction.
use super::super::{court, fund};
use super::*;
use crate::{meter::Meter, money, typed::Split};
use chain_state::keys::HolderKind;
use chain_tx::{
    hash::word_address,
    ids,
    nft_ops::{numbering, recipient, split},
};

pub(super) const OUT: u8 = 1;
const STARTED: u8 = 2;
const VACANT: u8 = 8;
const DORMANT: u8 = 4;

pub fn blockable(s: &dyn StateView, w: &B32) -> Result<bool, Fail> {
    Ok(load::<MachineTerms>(s, &machine_terms(w))?.is_some_and(|t| t.blockable != 0))
}

pub(super) fn owns(s: &dyn StateView, cx: &Cx, owner: &B32) -> Result<bool, Fail> {
    let Some(address) = word_address(owner) else { return Ok(false) };
    let Some(p) = money::bound_to(s, &address)? else { return Ok(false) };
    Ok(heirs::acts_for(s, &cx.params.rules, &cx.header.principal, &p)?)
}

fn state_machine(s: &dyn StateView, w: &B32) -> Result<bool, Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    Ok(a.state_root != ZERO32 && a.state_root != fields::bare_root() && exists(s, &machine_terms(w))?)
}

fn flags(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64, lien: bool) -> Result<u8, Fail> {
    let mut mask = work_flags(s, w, now)?;
    let l = load::<ClassLife>(s, &class_life(w, c))?.unwrap_or_default();
    let end = if q == 0 {
        l.term_end_ms
    } else {
        let u = unit(s, w, c, q, 3)?;
        if state_machine(s, w)? {
            let mut f = machine::unit_flags(s, w, c, q, now)?;
            if lien && machine::lien_exempt(s, w, c, q, now)? {
                f &= !3;
            }
            mask |= f;
        }
        if u.flags & (1 << 5) != 0 && court::stop_dormant(s, w, c, q, &u.holder, now)? > 0 {
            mask |= DORMANT;
        }
        load::<UnitTerm>(s, &unit_term(w, c, q))?.unwrap_or_default().term_end_ms
    };
    if end != 0 && now >= end {
        mask |= l.expired_flags;
    }
    Ok(mask)
}
pub fn flags_of(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<u8, Fail> {
    flags(s, w, c, q, now, false)
}
pub fn flags_of_lien(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<u8, Fail> {
    flags(s, w, c, q, now, true)
}
pub fn unit_live(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64) -> Result<bool, Fail> {
    let u = typed::get::<Unit, _>(s, &keys::unit(w, c, q))?;
    if u.status != Unit::HELD || u.flags & Unit::UNPLACED != 0 {
        return Ok(false);
    }
    let t = load::<UnitTerm>(s, &unit_term(w, c, q))?.unwrap_or_default();
    if t.flags & OUT != 0 {
        return Ok(false);
    }
    if t.term_end_ms != 0 && now >= t.term_end_ms {
        let l = load::<ClassLife>(s, &class_life(w, c))?.unwrap_or_default();
        if l.buckets_used() || now - t.term_end_ms > l.grace_ms {
            return Ok(false);
        }
    }
    if state_machine(s, w)? {
        let (index, _) = machine::unit_state_at(s, w, c, q, now)?;
        let m = load::<Machine>(s, &keys::nft_machine(w))?.ok_or(ExecError::Invariant("missing machine"))?;
        if m.states.get(index as usize).is_some_and(|v| v.flags & VACANT != 0) {
            return Ok(false);
        }
    }
    Ok(flags_of(s, w, c, q, now)? & (DORMANT | VACANT) == 0)
}

impl ClassLife {
    pub(super) fn buckets_used(&self) -> bool {
        self.grid_ms != 0 || self.term_end_ms != 0
    }
    pub(super) fn alive(&self, now: u64) -> Result<u64, Fail> {
        self.buckets.iter().filter(|b| b.end_ms > now).try_fold(self.live_open, |n, b| add(n, b.count))
    }
    fn bucket_index(&self, end: u64) -> Result<usize, Fail> {
        if self.grid_ms == 0 {
            return Ok(0);
        }
        Ok((sub(end, self.grid_anchor_ms)? / self.grid_ms % 8) as usize)
    }
    fn count_in(&mut self, end: u64, q: u64, now: u64) -> Result<(), Fail> {
        if end == 0 {
            self.live_open = add(self.live_open, q)?;
        } else if self.buckets_used() && end > now {
            let index = self.bucket_index(end)?;
            let b = &mut self.buckets[index];
            if b.end_ms != end {
                if b.end_ms > now && b.count != 0 {
                    return Err(ExecError::Invariant("overlapping live buckets").into());
                }
                *b = Bucket { end_ms: end, count: 0 };
            }
            b.count = add(b.count, q)?;
        }
        Ok(())
    }
    fn count_out(&mut self, end: u64, q: u64, now: u64) -> Result<(), Fail> {
        if end == 0 {
            self.live_open = sub(self.live_open, q)?;
        } else if self.buckets_used() && end > now {
            let index = self.bucket_index(end)?;
            let b = &mut self.buckets[index];
            if b.end_ms == end {
                b.count = sub(b.count, q)?;
            }
        }
        Ok(())
    }
    fn begin(&mut self, t: &mut UnitTerm, now: u64) -> Result<(), Fail> {
        let end = if self.term_end_ms != 0 {
            self.term_end_ms
        } else if self.term_ms != 0 {
            let end = add(now, self.term_ms)?;
            if self.grid_ms == 0 {
                end
            } else {
                end - sub(end, self.grid_anchor_ms)? % self.grid_ms
            }
        } else {
            0
        };
        if end != 0 {
            t.term_start_ms = now;
            t.term_end_ms = end;
            t.flags |= STARTED;
        }
        self.count_in(end, 1, now)
    }
    fn period(&mut self, now: u64) -> Result<(), Fail> {
        if let Some(index) = sub(now, self.period_anchor_ms)?.checked_div(self.period_ms) {
            if self.period_index != index {
                self.period_index = index;
                self.period_minted = 0;
            }
        }
        Ok(())
    }
}

pub fn term_start(s: &mut dyn StateWrite, w: &B32, c: u8, q: u64, state: u8, now: u64) -> Result<(), Fail> {
    let key = class_life(w, c);
    let Some(mut l) = load::<ClassLife>(s, &key)? else { return Ok(()) };
    if l.term_on_state == 255 || l.term_on_state != state || l.term_ms == 0 {
        return Ok(());
    }
    let k = unit_term(w, c, q);
    let mut t = load::<UnitTerm>(s, &k)?.ok_or(ExecError::Invariant("term start without a unit term"))?;
    if t.flags & (OUT | STARTED) == 0 {
        l.count_out(0, 1, now)?;
        l.begin(&mut t, now)?;
        save(s, &key, &l)?;
        save(s, &k, &t)?;
    }
    Ok(())
}

pub fn issue_check(s: &dyn StateView, w: &B32, c: u8, q: u64, now: u64, sold: bool) -> Result<(), Fail> {
    if sold {
        return Ok(());
    }
    ensure(work_flags(s, w, now)? & (1 << 4) == 0, 0x3806, 1)?;
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    if a.court != ZERO32 {
        ensure(!court::issue_paused(s, w, now)?, 0x3844, 1)?;
    }
    if let Some(mut l) = load::<ClassLife>(s, &class_life(w, c))? {
        l.fold(now);
        if l.max_per_period != 0 {
            l.period(now)?;
            ensure(add(l.period_minted, q)? <= l.max_per_period, 0x380d, 2)?;
        }
        if l.seats != 0 {
            ensure(add(l.alive(now)?, q)? <= l.seats, 0x3808, 2)?;
        }
    }
    Ok(())
}

pub fn issue_note(
    s: &mut dyn StateWrite,
    w: &B32,
    c: u8,
    q: u64,
    first_serial: u64,
    now: u64,
    sold: bool,
) -> Result<(), Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    let key = class_life(w, c);
    let mut life = load::<ClassLife>(s, &key)?;
    let mut first = None;
    if state_machine(s, w)? {
        let t = load::<MachineTerms>(s, &machine_terms(w))?.ok_or(ExecError::Invariant("missing machine terms"))?;
        let m = load::<Machine>(s, &keys::nft_machine(w))?.ok_or(ExecError::Invariant("missing machine"))?;
        if usize::from(t.work_states) < m.states.len() {
            first = Some(t.work_states);
        }
    }
    if !sold {
        if let Some(l) = &mut life {
            if l.max_per_period != 0 {
                l.period(now)?;
                l.period_minted = add(l.period_minted, q)?;
            }
        }
    }
    if life.is_some() || first.is_some() {
        if class(s, w, c)?.numbering == numbering::NONE {
            if let Some(l) = &mut life {
                l.count_in(l.term_end_ms, q, now)?;
            }
        } else {
            ensure(first_serial != 0, 0x0109, 3)?;
            for i in 0..q {
                let serial = add(first_serial, i)?;
                let mut u = unit(s, w, c, serial, 3)?;
                if let Some(start) = first {
                    u.state_index = start;
                    typed::put(s, &keys::unit(w, c, serial), &u)?;
                }
                let mut t = UnitTerm { since_ms: now, content_state: 255, ..Default::default() };
                if let Some(l) = &mut life {
                    if l.term_end_ms != 0 || l.term_on_state == 255 || Some(l.term_on_state) == first {
                        l.begin(&mut t, now)?;
                    } else {
                        l.count_in(0, 1, now)?;
                    }
                }
                save(s, &unit_term(w, c, serial), &t)?;
            }
        }
        if let Some(l) = life {
            save(s, &key, &l)?;
        }
    }
    if a.court != ZERO32 {
        court::day_mark(s, w, c, q, now)?;
    }
    Ok(())
}

fn pay_renewal(s: &mut dyn StateWrite, cx: &Cx, w: &B32, l: &ClassLife, asset: &B32) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let amount = l.renew_price;
    ensure(*asset == cx.params.currency_asset || *asset != ids::asset_fake6529(), 0x3813, 2)?;
    if amount == 0 {
        return Ok(());
    }
    ensure(money::balance(s, HolderKind::Principal, p, asset)? >= amount, 0x1007, 4)?;
    if l.renew_to != 0 {
        cx.meter.add(2_000)?;
        return fund::account_credit(s, cx, w, l.renew_to, p, asset, amount);
    }
    let pay = typed::get_present::<Split, _>(s, &keys::split(w, split::PRIMARY), "missing primary split")?;
    cx.meter.add(1_500 * pay.shares.len() as u64)?;
    let mut rest = amount;
    money::debit(s, HolderKind::Principal, p, asset, amount)?;
    // Give the indivisible remainder to the first recipient.
    for (i, v) in pay.shares.iter().enumerate().rev() {
        let part = if i == 0 { rest } else { amount.checked_mul(v.bps.into()).ok_or_else(overflow)? / 10_000 };
        rest = rest.checked_sub(part).ok_or_else(overflow)?;
        if part == 0 {
            continue;
        }
        match v.recipient_kind {
            recipient::ADDRESS => {
                let address = word_address(&v.recipient).ok_or(ExecError::Invariant("invalid split address"))?;
                money::credit_unbound(s, &address, asset, part, cx.block.height)?;
            }
            recipient::PRINCIPAL => {
                let (dest, _) = heirs::heir(s, &v.recipient)?;
                money::credit(s, HolderKind::Principal, &dest, asset, part)?;
            }
            _ => return Err(Fail::field(0x380c, 4)),
        }
    }
    if rest != 0 {
        return Err(ExecError::Invariant("missing renewal recipient").into());
    }
    Ok(())
}

pub(super) fn renew(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    body: &Value,
    c: u8,
    q: u64,
    max_pay: u128,
) -> Result<(), Fail> {
    let a = work(s, cx, w, Work::OPEN)?;
    let now = cx.block.time_ms;
    let key = class_life(w, c);
    let mut l = load::<ClassLife>(s, &key)?.filter(|l| l.renew_by != 0).ok_or(Fail::field(0x380c, 2))?;
    let u = unit(s, w, c, q, 3)?;
    ensure(u.status == Unit::HELD, 0x341a, 3)?;
    let k = unit_term(w, c, q);
    let old = load::<UnitTerm>(s, &k)?.unwrap_or_default();
    let end = old.term_end_ms;
    ensure(old.flags & STARTED != 0 && end != 0, 0x380c, 3)?;
    read_states(s, cx, &a, w, 1)?;
    let machine = state_machine(s, w)?;
    ensure(old.flags & OUT == 0, 0x3811, 3)?;
    if machine {
        let (index, _) = machine::unit_state_at(s, w, c, q, now)?;
        let m = load::<Machine>(s, &keys::nft_machine(w))?.ok_or(ExecError::Invariant("missing machine"))?;
        ensure(m.states.get(index as usize).is_none_or(|state| state.flags & VACANT == 0), 0x3811, 3)?;
    }
    let next = add(end, l.term_ms)?;
    ensure(now <= add(end, l.grace_ms)? && now < next, 0x3811, 3)?;
    ensure(l.grid_ms == 0 || end.saturating_sub(now) <= l.term_ms, 0x380c, 3)?;
    ensure(l.max_renewals == 0 || old.renewals < l.max_renewals, 0x380c, 3)?;
    let target = if machine && end <= now { machine::renew_target(s, w, c, q, now)? } else { None };
    if l.renew_by == 0x80 {
        ensure(owns(s, cx, &u.holder)?, 0x1004, 3)?;
        authority::own(body, 5)?;
        if let Some(to) = target {
            if u.flags & !0x861 != 0 {
                ensure(machine::renew_clear(s, w, c, q, to, now, next)?, 0x341a, 3)?;
            }
        }
    } else {
        authority::authorize(s, cx, w, Who::Party(l.renew_by), 0x1806, body, 5)?;
    }
    ensure(l.renew_price <= max_pay, 0x380c, 4)?;
    let currency = class(s, w, c)?.pay_asset;
    let asset = if currency == ZERO32 { a.birth_currency } else { currency };
    pay_renewal(s, cx, w, &l, &asset)?;
    l.fold(now);
    if end <= now && l.seats != 0 {
        ensure(l.alive(now)? < l.seats, 0x3808, 2)?;
    }
    if machine {
        machine::freeze_lazy(s, cx, w, c, q)?;
        if target.is_some() {
            machine::renew_edge(s, cx, w, c, q)?;
        }
    }
    let mut t = load::<UnitTerm>(s, &k)?.ok_or(ExecError::Invariant("missing renewal term"))?;
    t.term_end_ms = next;
    t.renewals = t.renewals.checked_add(1).ok_or_else(overflow)?;
    l.count_out(end, 1, now)?;
    l.count_in(next, 1, now)?;
    save(s, &key, &l)?;
    save(s, &k, &t)?;
    let mut u = unit(s, w, c, q, 3)?;
    event(cx, &mut u.history_root, 85, &cx.header.principal, &ZERO32, t.renewals.into(), l.renew_price);
    typed::put(s, &keys::unit(w, c, q), &u)?;
    Ok(())
}

enum End<'a> {
    Burn(&'a Meter),
    Vacate(&'a Meter),
    Pending,
    Settled,
}

fn gone(s: &mut dyn StateWrite, w: &B32, c: u8, serial: u64, now: u64, end: End<'_>) -> Result<(), Fail> {
    let burn = matches!(end, End::Burn(_) | End::Pending);
    let meter = match end {
        End::Burn(meter) | End::Vacate(meter) => Some(meter),
        End::Pending | End::Settled => None,
    };
    let key = class_life(w, c);
    let mut life = load::<ClassLife>(s, &key)?;
    if let Some(meter) = meter.filter(|_| life.is_some()) {
        meter.add(2_000)?;
    }
    let k = unit_term(w, c, serial);
    let Some(mut t) = load::<UnitTerm>(s, &k)? else {
        if life.is_some() {
            return Err(ExecError::Invariant("missing unit term").into());
        }
        return Ok(());
    };
    let was_out = t.flags & OUT != 0;
    if was_out && !burn {
        return Ok(());
    }
    let withdraw = !was_out && (t.term_end_ms == 0 || now < t.term_end_ms);
    if let Some(l) = &mut life {
        if was_out {
            l.out_live = sub(l.out_live, 1)?;
        } else {
            l.count_out(t.term_end_ms, 1, now)?;
            if !burn {
                l.out_live = add(l.out_live, 1)?;
            }
        }
        if let Some(meter) = meter.filter(|_| l.life_flags & 2 != 0 && (burn || withdraw)) {
            ballots::gone(s, w, c, serial, now, burn, withdraw, meter)?;
        }
        save(s, &key, l)?;
    }
    if !was_out {
        if withdraw {
            t.term_end_ms = now;
        }
        t.flags |= OUT;
        save(s, &k, &t)?;
    }
    Ok(())
}

/// A lazy term which ended by the clock leaves every past vote intact.
pub fn unit_gone(s: &mut dyn StateWrite, w: &B32, c: u8, serial: u64, now: u64) -> Result<(), Fail> {
    gone(s, w, c, serial, now, End::Settled)
}

pub fn vacate(s: &mut dyn StateWrite, cx: &Cx, w: &B32, c: u8, serial: u64, now: u64) -> Result<(), Fail> {
    gone(s, w, c, serial, now, End::Vacate(cx.meter))
}

pub fn before_burn(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    serial: u64,
    q: u64,
    owner: &B32,
) -> Result<(), Fail> {
    let now = cx.block.time_ms;
    if serial != 0 {
        let u = unit(s, w, c, serial, 3)?;
        ensure(u.status == Unit::HELD && u.holder == *owner, 0x341a, 3)?;
        return gone(s, w, c, serial, now, End::Burn(cx.meter));
    }
    let key = class_life(w, c);
    if let Some(mut l) = load::<ClassLife>(s, &key)? {
        cx.meter.add(2_000)?;
        let h = typed::get::<crate::typed::Holding, _>(s, &keys::holding(w, c, owner))?;
        ensure(h.quantity >= q, 0x3405, 4)?;
        l.count_out(l.term_end_ms, q, now)?;
        if l.life_flags & 2 != 0 {
            let short = q.saturating_sub(sub(sub(h.quantity, h.locked)?, h.granted)?);
            if short != 0 {
                ballots::burn_pooled(s, cx, w, c, owner, short)?;
            }
        }
        save(s, &key, &l)?;
    }
    Ok(())
}

/// Charge for the shared work reading once, including the issuer's test of FINAL.
/// A previously settled sale needs no fresh authorization.
pub fn checked_issue(s: &dyn StateView, cx: &Cx, w: &B32, c: u8, q: u64, now: u64, sold: bool) -> Result<(), Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    if exists(s, &class_life(w, c))? {
        cx.meter.add(1_000)?;
    }
    read_states(s, cx, &a, w, 0)?;
    if !sold && a.court != ZERO32 {
        cx.meter.add(1_000)?;
    }
    issue_check(s, w, c, q, now, sold)
}

/// Call after writing the new class count and the numbered units. A sale
/// settled in an earlier transaction still takes a mark when it lands.
#[allow(clippy::too_many_arguments)]
pub fn noted_issue(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    q: u64,
    first_serial: u64,
    now: u64,
    sold: bool,
) -> Result<(), Fail> {
    let a = typed::get::<Work, _>(s, &keys::work(w))?;
    if a.court != ZERO32 {
        cx.meter.add(court::day_mark_work(s, w, c)?)?;
    }
    issue_note(s, w, c, q, first_serial, now, sold)
}

/// A returned first receipt never landed. It has no holder, vote or lock.
pub fn burn_pending(s: &mut dyn StateWrite, w: &B32, c: u8, serial: u64, q: u64, now: u64) -> Result<(), Fail> {
    if serial != 0 {
        return gone(s, w, c, serial, now, End::Pending);
    }
    let k = class_life(w, c);
    if let Some(mut l) = load::<ClassLife>(s, &k)? {
        l.count_out(l.term_end_ms, q, now)?;
        save(s, &k, &l)?;
    }
    Ok(())
}
