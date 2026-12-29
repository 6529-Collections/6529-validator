use super::*;

pub fn court_of(s: &dyn StateView, w: &B32) -> Result<u8, Fail> {
    Ok(Reach::get(s, w)?.map_or(0, |r| r.party))
}
pub fn court_may(s: &dyn StateView, w: &B32, bit: u8, now: u64) -> Result<(), Fail> {
    let r = effective(s, w, now)?.ok_or(Fail::field(0x3840, 1))?;
    r.permit(s, w, bit, now)
}
pub fn issue_paused(s: &dyn StateView, w: &B32, now: u64) -> Result<bool, Fail> {
    Ok(Reach::get(s, w)?.is_some_and(|r| now < r.paused_until))
}
pub fn draft_refused(s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
    if Reach::get(s, w)?.is_some() {
        remove(s, &key(REACH, w).build())?
    }
    Ok(())
}
pub fn accept(s: &dyn StateView, w: &B32, now: u64) -> Result<(), Fail> {
    let item = work(s, w)?;
    Reach::get(s, w)?.unwrap_or_default().validate(s, w, &item, now)
}

pub fn day_mark_work(s: &dyn StateView, w: &B32, c: u8) -> Result<u64, Fail> {
    let Some(r) = Reach::get(s, w)? else { return Ok(0) };
    Ok(1000 + 1000 * u64::from(r.scope(9, c).is_some_and(|t| t.next != 0)))
}

/// Called after the new minted count is stored. Days need not be consecutive.
pub fn day_mark(s: &mut dyn StateWrite, w: &B32, c: u8, q: u64, now: u64) -> Result<(), Fail> {
    let Some(r) = Reach::get(s, w)? else { return Ok(()) };
    let Some(i) = r.scope_index(9, c) else { return Ok(()) };
    let mut scope = r.scopes[i].clone();
    if scope.next != 0 {
        let t = Narrowing::load(s, &term_key(w, 2, i as u8))?.ok_or_else(corrupt)?;
        if t.ms <= now {
            scope.apply(t)?
        }
    }
    if scope.off != 0 || scope.window == 0 {
        return Ok(());
    }
    let after = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?.minted;
    let before = after.checked_sub(q).ok_or_else(corrupt)?;
    let k = mark_key(w, c, (now / DAY) as u32);
    let mut mark = DayMark::load(s, &k)?.unwrap_or(DayMark { before, after: before, revoked: 0 });
    if mark.after != before {
        return Err(corrupt());
    }
    mark.after = after;
    mark.save(s, &k)
}

impl Scope {
    fn parse(b: Body<'_>) -> Self {
        Self {
            power: b.byte(1),
            class: b.byte(2),
            off: 0,
            needs_hold: b.byte(4),
            refund: b.byte(5),
            amount: b.amount(6),
            account: b.byte(7),
            min_bps: b.ms(8) as u16,
            window: b.ms(9),
            length: b.ms(10),
            gap: b.ms(11),
            take: b.ms(12),
            next: 0,
        }
    }
    fn apply(&mut self, t: Narrowing) -> Result<(), Fail> {
        let v = t.value as u64;
        match t.field {
            10 => self.off = 1,
            11 => self.window = v,
            12 => self.needs_hold = 1,
            13 => self.amount = t.value,
            14 => self.min_bps = v as u16,
            15 => self.length = v,
            16 => self.gap = v,
            17 => self.take = v,
            _ => return Err(corrupt()),
        }
        self.next = 0;
        Ok(())
    }
}
impl Reach {
    pub(super) fn permit(&self, s: &dyn StateView, w: &B32, bit: u8, now: u64) -> Result<(), Fail> {
        require(self.party != 0, 0x3840, 1)?;
        require(bit <= 5 && self.may & (1 << bit) != 0 && roles::work_flags(s, w, now)? & FINAL == 0, 0x3841, 1)
    }
    fn validate(&self, s: &dyn StateView, w: &B32, item: &Work, now: u64) -> Result<(), Fail> {
        let terms = authority::terms(s, w)?;
        if self.party != 0 {
            let party = terms.parties.get(self.party as usize - 1);
            require(party.is_some_and(|p| matches!(p.kind, 1 | 2 | 3 | 5 | 8)), 0x3802, 2)?;
        }
        let cov = typed::get::<Covenant, _>(s, &keys::covenant(w))?;
        for p in &cov.powers {
            require(p.holder != 7 || self.party != 0, 0x384e, 2)?;
            require(p.power != 11 || p.holder == 7, 0x384e, 11)?;
            require(!(9..=11).contains(&p.power) || self.scopes.iter().any(|x| x.power == p.power), 0x384e, 11)?;
        }
        for (i, t) in self.scopes.iter().enumerate() {
            require((t.power != 11 && t.needs_hold == 0) || self.party != 0, 0x384e, 2)?;
            require(t.needs_hold == 0 || self.may & 1 != 0, 0x384e, 3)?;
            require(t.class <= item.class_count && cov.powers.iter().any(|p| p.power == t.power), 0x384e, 11)
                .map_err(|e| at(i, e, 11))?;
            // The refund account can open later. A paid revocation
            // verifies the account and available balance before the burn.
        }
        for c in 1..=item.class_count {
            let class = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
            self.class_ok(c, &class)?;
            guard::guard_class(s, w, c, &class, &cov, now)?;
        }
        Ok(())
    }
    pub(super) fn class_ok(&self, c: u8, class: &NftClass) -> Result<(), Fail> {
        if self.may & 1 != 0 || (9..=11).any(|power| self.scope(power, c).is_some()) {
            require(class.storage == 1, 0x384e, 11)?;
        }
        if self.scope(9, c).is_some_and(|scope| scope.window != 0) {
            require(matches!(class.numbering, 1 | 2), 0x384e, 11)?;
        }
        Ok(())
    }
    fn apply(&mut self, t: Narrowing) -> Result<(), Fail> {
        let v = t.value as u64;
        match t.field {
            1 if v < 6 => self.may &= !(1 << v),
            2 => self.stop = v,
            3 => self.stop_budget = v,
            4 => self.stop_gap = v,
            5 => self.pause = v,
            6 => self.pause_budget = v,
            7 => self.pause_gap = v,
            8 => self.stops_use = 0,
            _ => return Err(corrupt()),
        }
        self.court_next = 0;
        Ok(())
    }

    /// Reads apply matured terms without changing state. For a prospective
    /// change include pending terms too, so two valid edits cannot conflict.
    fn resolve(&mut self, s: &dyn StateView, w: &B32, now: u64) -> Result<(), Fail> {
        let pending = |target, index| Narrowing::load(s, &term_key(w, target, index))?.ok_or_else(corrupt);
        if self.court_next != 0 {
            let t = pending(1, 0)?;
            if t.ms <= now {
                self.apply(t)?
            }
        }
        for (i, scope) in self.scopes.iter_mut().enumerate() {
            if scope.next == 0 {
                continue;
            }
            let t = pending(2, i as u8)?;
            if t.ms <= now {
                scope.apply(t)?
            }
        }
        Ok(())
    }

    /// Folding is coupled to the write. A stop, payout or status query
    /// cannot accidentally reset a pending change.
    pub(super) fn put_folded(&self, s: &mut dyn StateWrite, w: &B32) -> Result<(), Fail> {
        let stored = Reach::get(s, w)?.ok_or_else(corrupt)?;
        if stored.court_next != 0 && self.court_next == 0 {
            remove(s, &term_key(w, 1, 0))?
        }
        for (i, t) in stored.scopes.iter().enumerate() {
            if t.next != 0 && self.scopes[i].next == 0 {
                remove(s, &term_key(w, 2, i as u8))?
            }
        }
        self.save(s, &key(REACH, w).build())
    }
}

pub(super) fn effective(s: &dyn StateView, w: &B32, now: u64) -> Result<Option<Reach>, Fail> {
    let Some(mut r) = Reach::get(s, w)? else { return Ok(None) };
    r.resolve(s, w, now)?;
    Ok(Some(r))
}

impl Action<'_, '_> {
    pub(super) fn declare(&self, s: &mut dyn StateWrite, mut item: Work) -> Result<(), Fail> {
        let b = self.body;
        let w = &self.w;
        require(item.status == Work::DRAFT, 0x3410, 1)?;
        require(self.now < item.expires_ms, 0x3424, 1)?;
        require(heirs::acts_for(s, &self.cx.params.rules, &self.cx.header.principal, &item.maker)?, 0x1004, 1)?;
        require(authority::terms(s, w)?.features & (1 << 13) != 0, 0x3801, 1)?;
        let r = Reach {
            party: b.byte(2),
            may: b.ms(3) as u16,
            stops_use: b.byte(4),
            stop: b.ms(5),
            stop_budget: b.ms(6),
            stop_gap: b.ms(7),
            pause: b.ms(8),
            pause_budget: b.ms(9),
            pause_gap: b.ms(10),
            scopes: b.list(11).iter().map(|v| Scope::parse(Body::new(v))).collect(),
            ..Default::default()
        };
        r.validate(s, w, &item, self.now)?;
        if r.party == 0 && r.scopes.is_empty() {
            draft_refused(s, w)?;
            item.court = ZERO32;
        } else {
            r.save(s, &key(REACH, w).build())?;
            item.court = ids::derived_id(w, 0, REACH);
        }
        item.accepted = 0;
        typed::put(s, &keys::work(w), &item)?;
        self.note(
            s,
            104,
            &self.cx.header.principal,
            &item.court,
            r.scopes.len() as u64,
            b.amount(2) * 65536 + b.amount(3),
        )
    }

    fn narrower(
        &self,
        s: &dyn StateView,
        r: &Reach,
        cov: &Covenant,
        index: usize,
        field: u8,
        value: u128,
    ) -> Result<bool, Fail> {
        if field != 13 && value > u128::from(u64::MAX) {
            return Ok(false);
        }
        let v = value as u64;
        let reduced = |x: u64| v >= 1 && v < x;
        let t = if field >= 10 { &r.scopes[index] } else { &Scope::default() };
        let item = work(s, &self.w)?;
        Ok(match field {
            1 => {
                let coll = nft::collection_of(s, &item)?;
                v < 6
                    && r.may & (1 << v) != 0
                    && (v != 0
                        || !r.scopes.iter().any(|x| {
                            x.off == 0
                                && x.needs_hold == 1
                                && nft::in_force(cov, coll.as_ref(), x.power, self.now).is_some()
                        }))
            }
            2 => reduced(r.stop),
            3 => {
                v < r.stop_budget
                    && v >= r.stop
                    && r.scopes.iter().all(|x| x.power != 11 || x.length.checked_add(x.take).is_some_and(|n| n <= v))
            }
            4 => v > r.stop_gap,
            5 => reduced(r.pause),
            6 => v < r.pause_budget && v >= r.pause,
            7 => v > r.pause_gap,
            8 => v == 0 && r.stops_use != 0,
            10 => v == 0 && t.off == 0,
            11 if t.power == 9 => {
                if t.window == 0 {
                    for c in 1..=item.class_count {
                        if r.scope_index(9, c) == Some(index) {
                            let cl = typed::get::<NftClass, _>(s, &keys::nft_class(&self.w, c))?;
                            if cl.minted != 0 || !matches!(cl.numbering, 1 | 2) {
                                return Ok(false);
                            }
                        }
                    }
                }
                v != 0 && (t.window == 0 || v < t.window)
            }
            12 => t.power == 9 && t.needs_hold == 0 && r.may & 1 != 0 && v == 0,
            13 => t.power == 9 && matches!(t.refund, 1 | 3 | 4) && value > t.amount,
            14 => t.power == 9 && t.refund == 5 && v > u64::from(t.min_bps) && v <= 10_000,
            15 if t.power == 10 => reduced(t.length),
            15 if t.power == 11 => v > t.length && v.checked_add(t.take).is_some_and(|n| n <= r.stop_budget),
            16 => t.power == 10 && v > t.gap,
            17 => t.power == 11 && reduced(t.take),
            _ => false,
        })
    }

    pub(super) fn narrow(&self, s: &mut dyn StateWrite, mut r: Reach) -> Result<(), Fail> {
        let b = self.body;
        let (target, i, field, value) = (b.byte(2), b.byte(3), b.byte(4), b.amount(5));
        let w = &self.w;
        let power = if target == 1 {
            Who::Court
        } else {
            Who::Holder(r.scopes.get(i as usize).ok_or(Fail::field(0x1002, 3))?.power)
        };
        self.auth(s, power, 6)?;
        let cov = nft::covenant_of(s, w)?;
        let flag = if target == 1 { &mut r.court_next } else { &mut r.scopes[i as usize].next };
        require(*flag == 0, 0x3850, 3)?;
        *flag = 1;
        let future = effective(s, w, u64::MAX)?.ok_or_else(corrupt)?;
        require(self.narrower(s, &future, &cov, i as usize, field, value)?, 0x384d, 5)?;
        let ms = self.now.saturating_add(u64::from(cov.delay_days) * DAY);
        let (by, wallet) = if matches!(b.row(6).byte(1), 0 | 9) {
            (self.cx.header.principal, self.cx.header.key_id)
        } else {
            (ZERO32, ZERO32)
        };
        Narrowing { field, value, ms, by, wallet }.save(s, &term_key(w, target, i))?;
        r.put_folded(s, w)?;
        self.note(s, 105, &self.cx.header.principal, &ZERO32, b.ms(2) * 65536 + b.ms(3) * 256 + b.ms(4), value)
    }
}

/// Slot eight of POWER_CANCEL addresses the court terms at zero and
/// scopes from one. Carrying a collective decision grants no cancellation.
pub fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, w: &B32, index: u8, body: &Value) -> Result<(), Fail> {
    let item = typed::get::<Work, _>(s, &keys::work(w))?;
    require(item.status != 0, 0x1002, 2)?;
    require(item.birth_currency == cx.params.currency_asset, 0x3411, 2)?;
    let now = cx.block.time_ms;
    let missing = || Fail::field(0x341f, 4);
    let mut r = effective(s, w, now)?.ok_or_else(missing)?;
    let (target, i, flag) = if index == 0 {
        (1, 0, &mut r.court_next)
    } else {
        let i = index - 1;
        (2, i, &mut r.scopes.get_mut(i as usize).ok_or_else(missing)?.next)
    };
    require(*flag != 0, 0x341f, 4)?;
    let pending = Narrowing::load(s, &term_key(w, target, i))?.ok_or_else(corrupt)?;
    let p = &cx.header.principal;
    require(pending.by != ZERO32 && heirs::acts_for(s, &cx.params.rules, p, &pending.by)?, 0x1004, 2)?;
    let actor = typed::get::<Principal, _>(s, &keys::principal(p))?;
    require(actor.kind != Principal::PERSON || cx.header.key_id != pending.wallet, 0x3420, 0)?;
    authority::own(body, 6)?;
    *flag = 0;
    r.put_folded(s, w)?;
    let mut item = item;
    item.provenance_root = nft::event_root(
        &item.provenance_root,
        nft::event::ACT_CANCELLED,
        now,
        cx.tx_id,
        p,
        &ZERO32,
        8 * 256 + u64::from(index),
        255,
    );
    typed::put(s, &keys::work(w), &item)?;
    Ok(())
}
