use super::*;
use crate::handlers::nft_rights::vault;
use chain_tx::nft_rights::Item;
use guard::stop_key;

#[derive(Clone, Copy)]
pub(super) struct Target {
    pub c: u8,
    pub serial: u64,
    pub p: B32,
    pub q: u64,
}

impl Target {
    pub fn row(v: &Value) -> Self {
        let b = Body::new(v);
        Self { c: b.byte(1), serial: b.ms(2), p: b.id(3), q: b.ms(4) }
    }
    pub fn item(self, w: &B32) -> Item {
        Item { work: *w, class: self.c, serial: self.serial }
    }
    pub fn stop(self, w: &B32) -> Vec<u8> {
        stop_key(w, self.c, self.serial, &self.p)
    }
    pub fn unit(self, w: &B32) -> Vec<u8> {
        keys::unit(w, self.c, self.serial)
    }
    pub fn pooled(self) -> bool {
        self.serial == 0
    }

    /// Read the owner that a strip will debit. A pending unit
    /// belongs to its sender, and a vaulted unit to the top-level holder.
    pub fn holder(self, s: &dyn StateView, w: &B32, taking: bool) -> Result<B32, Fail> {
        let class = typed::get::<NftClass, _>(s, &keys::nft_class(w, self.c))?;
        require(
            class.storage == 1 && if self.pooled() { class.numbering == 1 } else { matches!(class.numbering, 2 | 4) },
            0x3848,
            3,
        )?;
        if self.pooled() {
            if !taking {
                return Ok(self.p);
            }
            let principal = typed::get::<Principal, _>(s, &keys::principal(&self.p))?;
            let addr = address_word(&principal.anchor);
            require(owner(s, &addr)? == self.p, 0x3405, 3)?;
            let held = typed::get::<Holding, _>(s, &keys::holding(w, self.c, &addr))?;
            require(held.quantity >= self.q, 0x3405, 3)?;
            return Ok(addr);
        }
        let mut item = self.item(w);
        for depth in 0..=2 {
            let u = typed::get::<Unit, _>(s, &keys::unit(&item.work, item.class, item.serial))?;
            let wallet = match u.status {
                Unit::HELD => u.holder,
                Unit::PENDING => {
                    let r = typed::get::<Receipt, _>(s, &keys::receipt(&u.lock_ref))?;
                    require((r.work_id, r.class_index, r.serial) == (item.work, item.class, item.serial), 0x3848, 3)?;
                    // R8 burns a collective first receipt on return. NF8
                    // strip 6 needs a previous owner to receive it first.
                    // Never treat the submitting wallet as that owner.
                    require(!taking || r.origin != Receipt::MINT_AUTH, 0x3848, 3)?;
                    r.sender
                }
                5 if depth < 2 => {
                    item = vault::parent_of(s, item, &u)?;
                    continue;
                }
                _ => return Err(Fail::field(0x3848, 3)),
            };
            if self.p != ZERO32 {
                require(heirs::heir(s, &owner(s, &wallet)?)?.0 == heirs::heir(s, &self.p)?.0, 0x3849, 3)?;
            }
            return Ok(wallet);
        }
        Err(Fail::field(0x3848, 3))
    }
}

/// Extend an episode by the time newly covered. An early release never
/// brings the next reset date forward.
#[allow(clippy::too_many_arguments)]
pub(super) fn extend(
    now: u64,
    ms: u64,
    until: u64,
    again: u64,
    used: u64,
    budget: u64,
    gap: u64,
    take: bool,
) -> Result<(u64, u64, u64), Fail> {
    let end = now.saturating_add(ms);
    let added = end.saturating_sub(now.max(until));
    let total = if now >= again { added } else { used.saturating_add(added) };
    require((take || added != 0) && total <= budget, 0x3846, 3)?;
    let next = until.max(end);
    Ok((next, total, next.saturating_add(gap)))
}

impl Stop {
    pub(super) fn reset_take(&mut self) {
        self.recipient = ZERO32;
        self.take_qty = 0;
        self.take_hash = ZERO32;
        self.take_from = 0;
        self.take_until = 0;
    }

    pub(super) fn place(
        &mut self,
        now: u64,
        ms: u64,
        r: &Reach,
        tx: &B32,
        t: Target,
        take: bool,
    ) -> Result<bool, Fail> {
        require(!self.open(now), 0x3851, 3)?;
        self.reset_take();
        let fresh = self.c_until <= now;
        let old = if fresh { 0 } else { self.c_qty };
        (self.c_until, self.c_used, self.c_again) =
            extend(now, ms, self.c_until, self.c_again, self.c_used, r.stop_budget, r.stop_gap, take)?;
        if t.pooled() {
            self.c_qty = old.max(t.q)
        }
        if fresh || self.c_qty > old {
            self.c_since = now
        }
        self.c_ref = *tx;
        Ok(fresh)
    }
    pub(super) fn end_court(&mut self, now: u64) {
        if self.c_until > now {
            self.c_used = self.c_used.saturating_sub(self.c_until - now);
            self.c_until = now;
        }
        self.reset_take();
    }
    pub(super) fn end_all(&mut self, now: u64) {
        self.end_court(now);
        self.f_until = self.f_until.min(now);
    }
    pub(super) fn note_lien(
        &self,
        s: &mut dyn StateWrite,
        a: &Action<'_, '_>,
        u: &mut Unit,
        previous: u64,
    ) -> Result<(), Fail> {
        let new = self.end(a.now);
        if u.flags & LIEN != 0 && new != previous {
            fund::lien_stop_note(s, a.cx, u, u8::from(new < previous), new.abs_diff(previous))?
        }
        Ok(())
    }
}

pub(super) fn bump(u: &mut Unit) -> Result<(), Fail> {
    u.nonce = u.nonce.checked_add(1).ok_or(Fail::field(0x1008, 0))?;
    Ok(())
}

impl Action<'_, '_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn flag(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        h: &Stop,
        old: u64,
        raise: bool,
        set: u16,
        clear: u16,
    ) -> Result<(), Fail> {
        if t.pooled() {
            return Ok(());
        }
        let k = t.unit(&self.w);
        let mut u = typed::get::<Unit, _>(s, &k)?;
        if u.status == 0 {
            return Err(corrupt());
        }
        u.flags = (u.flags | set) & !clear;
        if h.c_until <= self.now {
            u.flags &= !COURT;
        }
        if h.f_until <= self.now {
            u.flags &= !FREEZE;
        }
        if raise {
            bump(&mut u)?
        }
        h.note_lien(s, self, &mut u, old)?;
        typed::put(s, &k, &u)?;
        Ok(())
    }

    pub(super) fn stop(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        let freeze = self.code == 0x184a;
        let ms = self.body.ms(3);
        let w = &self.w;
        let now = self.now;
        let tx = self.cx.tx_id;
        if freeze {
            self.auth(s, Who::Holder(10), 5)?
        } else {
            r.permit(s, w, 0, now)?;
            self.auth(s, Who::Court, 5)?;
            require(ms <= r.stop, 0x3846, 3)?;
        }
        let mut any = false;
        for target in self.body.list(4) {
            let t = Target::row(target);
            let k = t.stop(w);
            let mut h = Stop::load(s, &k)?.unwrap_or_default();
            let old = h.end(now);
            // Only target checks are skippable. Failure to read a witness or
            // update a lien is never a reason to silently ignore an order.
            let checked = (|| {
                let wallet = t.holder(s, w, false)?;
                let holder = if t.pooled() { t.p } else { owner(s, &wallet)? };
                let fresh = if freeze {
                    let scope = r.scope(10, t.c).ok_or(Fail::field(0x3841, 4))?;
                    require(ms <= scope.length, 0x3846, 3)?;
                    require(now >= h.f_again, 0x3847, 4)?;
                    h.f_until = now.saturating_add(ms);
                    h.f_again = h.f_until.saturating_add(scope.gap);
                    h.f_ref = *tx;
                    if t.pooled() {
                        h.f_qty = t.q
                    }
                    true
                } else {
                    h.place(now, ms, r, tx, t, false)?
                };
                Ok::<_, Fail>((holder, fresh))
            })();
            let (holder, fresh) = match checked {
                Ok(v) => v,
                Err(Fail::Rule(r)) => {
                    self.on(s, &t, 115, tx, &t.p, u128::from(r.code))?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            any = true;
            h.store(s, &k, now)?;
            self.flag(s, t, &h, old, fresh, if freeze { FREEZE } else { COURT }, 0)?;
            let v = if freeze { (1 << 127) | u128::from(h.f_until) } else { u128::from(h.c_until) };
            self.on(s, &t, 106, tx, &holder, v)?;
        }
        require(any, 0x384a, 4)
    }

    fn lift(&self, s: &mut dyn StateWrite, t: Target, mut h: Stop, mask: u8) -> Result<(), Fail> {
        let now = self.now;
        let old = h.end(now);
        let court = mask & 1 != 0 && h.c_until > now;
        let freeze = mask & 2 != 0 && h.f_until > now;
        require(court || freeze, 0x384a, 3)?;
        if court {
            h.end_court(now)
        }
        if freeze {
            h.f_until = now
        }
        let parts = u128::from(court) + 2 * u128::from(freeze);
        let clear = (if court { COURT } else { 0 }) | (if freeze { FREEZE } else { 0 });
        self.flag(s, t, &h, old, true, 0, clear)?;
        h.store(s, &t.stop(&self.w), now)?;
        self.on(s, &t, 107, &self.cx.header.principal, if court { &h.c_ref } else { &h.f_ref }, parts)
    }

    pub(super) fn release(&self, s: &mut dyn StateWrite, mut r: Reach) -> Result<(), Fail> {
        let w = &self.w;
        let p = &self.cx.header.principal;
        self.auth(s, Who::Court, 7)?;
        for (i, row) in self.body.list(3).iter().enumerate() {
            let t = Target::row(row);
            let h = Stop::load(s, &t.stop(w))?.unwrap_or_default();
            self.lift(s, t, h, self.body.byte(4)).map_err(|e| at(i, e, 3))?;
        }
        if self.body.byte(5) == 1 {
            require(r.paused_until > self.now, 0x384a, 5)?;
            r.pause_used = r.pause_used.saturating_sub(r.paused_until - self.now);
            r.paused_until = self.now;
            r.put_folded(s, w)?;
            self.note(s, 107, p, &ZERO32, 0, 4)?;
        }
        for (i, row) in self.body.list(6).iter().enumerate() {
            let account = row.as_uint().unwrap() as u8;
            fund::account_unpause(s, self.cx, w, account).map_err(|e| at(i, e, 6))?;
            self.note(s, 107, p, &ZERO32, u64::from(account) + 1, 4)?;
        }
        Ok(())
    }
    pub(super) fn clear(&self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let b = self.body;
        let t = Target { c: b.byte(2), serial: b.ms(3), p: b.id(4), q: u64::from(b.ms(3) != 0) };
        let k = t.stop(&self.w);
        let h = Stop::load(s, &k)?.ok_or(Fail::field(0x384a, 2))?;
        if b.byte(5) != 0 {
            require(h.f_until > self.now, 0x384a, 2)?;
            self.auth(s, Who::Holder(10), 6)?;
            return self.lift(s, t, h, 2);
        }
        let mut clear = 0;
        if !t.pooled() {
            let k = t.unit(&self.w);
            let mut u = typed::get::<Unit, _>(s, &k)?;
            if self.now >= h.c_until {
                clear |= u.flags & COURT
            }
            if self.now >= h.f_until {
                clear |= u.flags & FREEZE
            }
            if clear != 0 {
                u.flags &= !clear;
                typed::put(s, &k, &u)?;
            }
        }
        require(clear != 0 || h.deletable(self.now), 0x384f, 2)?;
        h.store(s, &k, self.now)
    }
}
