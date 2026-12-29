use super::*;
use crate::handlers::nft_rights::{pot, vault};
use chain_tx::{
    hash::{keccak256, uint_word},
    nft_rights::Item,
};
use std::collections::BTreeMap;

fn take_hash(b: Body<'_>, index: usize, after: usize) -> B32 {
    // abi.encode(tag, CE(children), CE(cut), uint64 cutAfterMs).
    let children = b.list(index);
    let cut = b.list(index + 1);
    let mut left = (children.len() as u32).to_be_bytes().to_vec();
    for v in children {
        let c = Body::new(v);
        left.push(c.byte(1));
        left.extend(c.ms(2).to_be_bytes())
    }
    let mut right = (cut.len() as u32).to_be_bytes().to_vec();
    for id in cut {
        right.extend(id.as_b32().unwrap())
    }
    let mut preimage = keccak256(b"6529.NftTake.v1").to_vec();
    preimage.extend(uint_word(128));
    preimage.extend(uint_word((160 + left.len().next_multiple_of(32)) as u128));
    preimage.extend(uint_word(b.amount(after)));
    for list in [left, right] {
        preimage.extend(uint_word(list.len() as u128));
        preimage.extend(list);
        preimage.resize(preimage.len().next_multiple_of(32), 0);
    }
    keccak256(&preimage)
}

fn take_fit(r: &chain_tx::rules::Rules, c: u64, entries: u64) -> bool {
    let bytes = 834 + 236 + 683 * entries;
    let sig = chain_tx::work::SECP256K1_SIG_WORK;
    let q = chain_tx::work::NftQuotes::W1;
    let work = 109_200 + 16 * q.rewrite + 16_000 + 100_000 + 48_264 + 16 * sig + q.child * c + q.rewrite * entries;
    work + bytes * u64::from(r.state_ru_per_byte) <= r.max_tx_work
}

impl Action<'_, '_> {
    fn children(&self, s: &mut dyn StateWrite, r: &Reach, t: Target, field: usize) -> Result<(Vec<Item>, u64), Fail> {
        if t.pooled() {
            return Ok((vec![], 0));
        }
        let w = &self.w;
        let contents = vault::contents(s, t.item(w))?;
        let mut returns = contents.len() as u64;
        let mut keep = Vec::new();
        for (i, v) in self.body.list(field).iter().enumerate() {
            let b = Body::new(v);
            let child = Target { c: b.byte(1), serial: b.ms(2), p: ZERO32, q: 1 };
            let item = child.item(w);
            if !contents.contains(&item) {
                if self.code == 0x1844 {
                    self.on(s, &child, 115, self.cx.tx_id, &ZERO32, 0x3848)?
                }
                continue;
            }
            if r.scope(11, item.class).is_none() {
                if self.code == 0x1844 {
                    return Err(Reject::field(0x3848, 4, i as u32 + 1).into());
                }
                continue;
            }
            returns = returns - 1 + vault::contents(s, item)?.len() as u64;
            keep.push(item)
        }
        Ok((keep, returns))
    }
    pub(super) fn recover(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        let w = &self.w;
        let b = self.body;
        let now = self.now;
        let tx = self.cx.tx_id;
        self.auth(s, Who::Holder(11), 8)?;
        require(b.ms(9) <= now, 0x3854, 9)?;
        let t = Target::row(&b.v[2]);
        let scope = r.scope(11, t.c).ok_or(Fail::field(0x3841, 3))?;
        let from = t.holder(s, w, true)?;
        let (keep, returns) = self.children(s, r, t, 4)?;
        require(take_fit(&self.cx.params.rules, keep.len() as u64, returns), 0x3855, 4)?;
        let (to, _) = recipient(s, b, 6)?;
        require(heirs::heir(s, &owner(s, &from)?)?.0 != heirs::heir(s, &to)?.0, 0x3408, 7)?;
        let k = t.stop(w);
        let mut h = Stop::load(s, &k)?.unwrap_or_default();
        let old = h.end(now);
        let added = h.place(now, scope.length.saturating_add(scope.take), r, tx, t, true)?;
        h.recipient = to;
        h.take_from = now.saturating_add(scope.length);
        h.take_until = h.take_from.saturating_add(scope.take);
        if t.pooled() {
            h.take_qty = t.q
        } else {
            h.take_hash = take_hash(b, 4, 9)
        }
        h.store(s, &k, now)?;
        self.flag(s, t, &h, old, added, COURT, 0)?;
        self.on(s, &t, 108, tx, &to, u128::from(h.take_from))
    }

    pub(super) fn take(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        let b = self.body;
        let w = &self.w;
        let now = self.now;
        let t = Target { c: b.byte(2), serial: b.ms(3), p: b.id(4), q: b.ms(5) };
        let k = t.stop(w);
        let mut h = Stop::load(s, &k)?.ok_or(Fail::field(0x384a, 2))?;
        require(h.open(now), 0x384a, 2)?;
        let p = &self.cx.header.principal;
        require(heirs::acts_for(s, &self.cx.params.rules, p, &h.recipient)?, 0x1004, 1)?;
        require(now >= h.take_from, 0x384b, 1)?;
        require(t.pooled() || h.take_hash == take_hash(b, 6, 10), 0x3853, 6)?;
        let item = work(s, w)?;
        let cov = nft::covenant_of(s, w)?;
        let coll = nft::collection_of(s, &item)?;
        require(
            nft::in_force(&cov, coll.as_ref(), 11, now).is_some() && roles::work_flags(s, w, now)? & FINAL == 0,
            0x3412,
            1,
        )?;
        require(r.scope(11, t.c).is_some(), 0x3841, 2)?;
        require(!t.pooled() || t.q <= h.take_qty, 0x3405, 5)?;
        let from = t.holder(s, w, true)?;
        let former = owner(s, &from)?;
        let to = self.cx.header.key_id;
        require(heirs::heir(s, &former)?.0 != *p && owner(s, &to)? == *p && to != from, 0x3408, 4)?;
        let (keep, returns) = self.children(s, r, t, 6)?;
        require(returns <= b.ms(9), 0x3856, 9)?;
        pot::fold(s, self.cx, w, t.c)?;
        self.strip(s, t, &from, Some(&to), 0, &keep)?;
        let cl = typed::get::<NftClass, _>(s, &keys::nft_class(w, t.c))?;
        self.land_check(s, &cl)?;
        for c in &keep {
            self.land_check(s, &typed::get::<NftClass, _>(s, &keys::nft_class(w, c.class))?)?;
        }
        fund::limit_recover(s, self.cx, w, t.c, &from, Some(&to), t.q)?;
        let previous = h.end(now);
        let mut cut = 0;
        let mut carried = 0;
        if t.pooled() {
            h.f_qty = h.f_qty.saturating_sub(t.q);
            h.c_qty = h.c_qty.saturating_sub(t.q);
            h.take_qty -= t.q;
            if h.take_qty == 0 {
                h.reset_take()
            }
            if h.c_qty == 0 {
                h.end_court(now)
            }
            self.land(s, t, &cl, &from, Some(&to), 0)?;
        } else {
            let uk = t.unit(w);
            let mut u = typed::get::<Unit, _>(s, &uk)?;
            // Removing a senior rank changes the first hold. Walk a snapshot
            // of the liens that survived the strips, in their original order.
            for id in fund::lien_ranks(s, &u)? {
                if b.list(7).iter().any(|v| v.as_b32() == Some(id))
                    || (b.ms(10) != 0 && fund::lien_opened(s, &id)? >= b.ms(10))
                {
                    fund::lien_cut(s, self.cx, &mut u, &id)?;
                    cut += 1;
                } else {
                    carried += 1;
                }
            }
            self.land(s, t, &cl, &from, Some(&to), u.basis)?;
            nft::leave(&mut u, now);
            u.holder = to;
            u.acquired_ms = now;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.flags &= !(COURT | FREEZE | Unit::PRIMARY_PENDING | Unit::UNPLACED);
            stops::bump(&mut u)?;
            if u.flags & LIEN != 0 {
                fund::lien_carry(s, self.cx, &mut u, &to)?;
            }
            h.end_all(now);
            h.note_lien(s, self, &mut u, previous)?;
            typed::put(s, &uk, &u)?;
            let parent = crate::handlers::market::unit_id(w, t.c, t.serial);
            for c in &keep {
                self.event(s, c.class, c.serial, 116, &parent, p, nft::class_quantity(c.class, 1), 0)?
            }
        }
        h.store(s, &k, now)?;
        self.on(s, &t, 109, &former, p, carried * 256 + cut)
    }

    fn land_check(&self, s: &dyn StateView, class: &NftClass) -> Result<(), Fail> {
        // NF4 takeCheck tests the recipient, not the restrictions on
        // sellers or gifts. GATED alone requires a group membership.
        let allowed = match class.binding {
            1 | 2 | 3 | 6 | 8 => true,
            5 => return crate::handlers::nft_rights::gate::prepaid_signer(s, self.cx, class, 2),
            _ => false,
        };
        require(allowed, 0x3479, 2)
    }

    /// NF1 Land and Dispose update the wallet's work and collection clocks
    /// and preserve the lots attached to pooled units.
    fn land(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        cl: &NftClass,
        from: &B32,
        to: Option<&B32>,
        mut basis: u128,
    ) -> Result<(), Fail> {
        let w = &self.w;
        let item = work(s, w)?;
        let mut a = nft::Holder::read(s, w, t.c, &item, from)?;
        let mut lots = None;
        if t.pooled() {
            basis = a.holding.avg_basis;
            a.take_marks(t.q);
            if nft::lots::active(cl, self.now) {
                lots = Some(nft::lots::take(&mut a.holding, t.q, false)?)
            }
        }
        a.dispose_for(t.q, self.now, cl, t.serial)?;
        a.write_class(s, w, t.c, &item, cl)?;
        if let Some(to) = to {
            let mut dest = nft::Holder::read(s, w, t.c, &item, to)?;
            if let Some(lots) = lots {
                nft::lots::acquire(&mut dest.holding, lots, t.q, basis)?
            }
            dest.acquire_for(t.q, self.now, basis, cl, t.serial)?;
            dest.write_class(s, w, t.c, &item, cl)?;
        }
        Ok(())
    }

    fn check_window(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        i: usize,
        scope: &Scope,
        h: &Stop,
        cl: &NftClass,
    ) -> Result<(), Fail> {
        if scope.window == 0 {
            return Ok(());
        }
        let day = self.body.list(4).get(i).ok_or(Fail::field(0x384c, 4))?.as_uint().unwrap() as u32;
        let k = mark_key(&self.w, t.c, day);
        let mut mark = DayMark::load(s, &k)?.ok_or(Fail::field(0x384c, 3))?;
        let at = if scope.needs_hold != 0 { h.c_since } else { self.now };
        let end = ((u64::from(day) + 1) * DAY).saturating_add(scope.window);
        require(
            matches!(cl.numbering, 1 | 2)
                && (t.pooled() || t.serial > mark.before && t.serial <= mark.after)
                && mark.after.saturating_sub(mark.before).saturating_sub(mark.revoked) >= t.q
                && at < end,
            0x384c,
            3,
        )?;
        mark.revoked += t.q;
        mark.save(s, &k)
    }

    fn prepare_burn(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        i: usize,
        scope: &Scope,
    ) -> Result<(B32, u128, u64), Fail> {
        let w = &self.w;
        let from = t.holder(s, w, true)?;
        let h = Stop::load(s, &t.stop(w))?.unwrap_or_default();
        require(scope.needs_hold == 0 || h.c_until > self.now && (!t.pooled() || h.c_qty >= t.q), 0x384a, 3)?;
        let cl = typed::get::<NftClass, _>(s, &keys::nft_class(w, t.c))?;
        self.check_window(s, t, i, scope, &h, &cl)?;
        let (basis, entries) = if t.pooled() {
            (typed::get::<Holding, _>(s, &keys::holding(w, t.c, &from))?.avg_basis, 0)
        } else {
            (typed::get::<Unit, _>(s, &t.unit(w))?.basis, vault::contents(s, t.item(w))?.len() as u64)
        };
        let unit = match scope.refund {
            0 => 0,
            1 => scope.amount,
            2 => cl.price,
            3 => basis.min(scope.amount),
            4 => {
                let value = self.body.list(5).get(i).ok_or(Fail::field(0x3852, 5))?.as_uint().unwrap();
                require(value <= basis.min(scope.amount), 0x3852, 5)?;
                value
            }
            5 => return Ok((from, u128::from(scope.min_bps), entries)),
            _ => return Err(corrupt()),
        };
        let want = unit.checked_mul(t.q.into()).ok_or(Fail::field(0x3845, 3))?;
        Ok((from, want, entries))
    }

    pub(super) fn revoke(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        self.auth(s, Who::Holder(9), 8)?;
        let w = &self.w;
        let mut batch = vec![];
        let mut budget = BTreeMap::<u8, u128>::new();
        let mut total = 0;
        for (i, row) in self.body.list(3).iter().enumerate() {
            let t = Target::row(row);
            let scope = r.scope(9, t.c).ok_or(Reject::field(0x3841, 3, i as u32 + 1))?;
            let (from, want, entries) = self.prepare_burn(s, t, i, scope).map_err(|e| match e {
                Fail::Rule(r) if r.code == 0x3852 => at(i, e, 5),
                Fail::Rule(r) if r.code == 0x384c && self.body.list(4).is_empty() => e,
                _ => at(i, e, 3),
            })?;
            total += entries;
            if matches!(scope.refund, 1..=4) {
                let amount = budget.entry(scope.account).or_default();
                *amount = amount.checked_add(want).ok_or(Fail::field(0x3845, 3))?
            }
            batch.push((t, scope, from, want));
        }
        require(total <= self.body.ms(7), 0x3856, 7)?;
        for (account, sum) in budget {
            let c = fund::account_class(s, w, account)?;
            let q = batch
                .iter()
                .filter(|(t, _, _, _)| t.c == c)
                .try_fold(0u64, |n, (t, _, _, _)| n.checked_add(t.q))
                .ok_or(Fail::field(0x3845, 3))?;
            require(fund::account_free(s, self.cx, w, account, q)? >= sum, 0x3845, 3)?;
        }
        // Targets are ordered by class. Settle a due record before the
        // first disposal changes either the holder or the denominator.
        let mut folded = None;
        for (i, (t, scope, from, want)) in batch.into_iter().enumerate() {
            if folded != Some(t.c) {
                pot::fold(s, self.cx, w, t.c)?;
                folded = Some(t.c);
            }
            self.strip(s, t, &from, None, i, &[])?;
            let paid = fund::refund_pay(s, self.cx, w, scope.account, t.c, t.serial, &from, t.q, scope.refund, want)?;
            self.burn(s, t, &from, scope.needs_hold == 1)?;
            let principal = owner(s, &from)?;
            self.on(s, &t, 110, self.cx.tx_id, &principal, paid)?;
        }
        Ok(())
    }

    fn burn(&self, s: &mut dyn StateWrite, t: Target, from: &B32, spent: bool) -> Result<(), Fail> {
        let w = &self.w;
        let ck = keys::nft_class(w, t.c);
        let now = self.now;
        let k = t.stop(w);
        let current = Stop::load(s, &k)?;
        let mut cl = typed::get::<NftClass, _>(s, &ck)?;
        let h = typed::get::<Holding, _>(s, &keys::holding(w, t.c, from))?;
        fund::limit_recover(s, self.cx, w, t.c, from, None, t.q)?;
        roles::before_burn(s, self.cx, w, t.c, t.serial, t.q, from)?;
        if !t.pooled() {
            let uk = t.unit(w);
            let mut u = typed::get::<Unit, _>(s, &uk)?;
            require(u.flags & LIEN == 0, 0x341a, 3)?;
            nft::leave(&mut u, now);
            u.holder = ZERO32;
            u.lock_ref = ZERO32;
            u.status = Unit::BURNED;
            u.flags = 0;
            stops::bump(&mut u)?;
            typed::put(s, &uk, &u)?;
        }
        self.land(s, t, &cl, from, None, 0)?;
        cl.burned = cl.burned.checked_add(t.q).filter(|n| *n <= cl.minted).ok_or_else(corrupt)?;
        typed::put(s, &ck, &cl)?;
        if let Some(mut stop) = current {
            if t.pooled() {
                let left = h.quantity.checked_sub(t.q).ok_or_else(corrupt)?;
                if spent {
                    stop.c_qty = stop.c_qty.saturating_sub(t.q)
                }
                stop.c_qty = stop.c_qty.min(left);
                stop.take_qty = stop.take_qty.min(stop.c_qty);
                stop.f_qty = stop.f_qty.min(left);
                if stop.take_qty == 0 {
                    stop.reset_take()
                }
                if stop.c_qty == 0 {
                    stop.end_court(now)
                }
            } else {
                stop.end_all(now)
            }
            stop.store(s, &k, now)?;
        }
        self.on(s, &t, nft::event::BURNED, from, &ZERO32, 0)
    }
}
