use super::*;
impl Action<'_, '_> {
    pub(super) fn pause(&self, s: &mut dyn StateWrite, mut r: Reach) -> Result<(), Fail> {
        let b = self.body;
        let w = &self.w;
        let ms = b.ms(3);
        let now = self.now;
        let tx = self.cx.tx_id;
        if b.byte(4) != 0 {
            r.permit(s, w, 1, now)?
        }
        if !b.list(5).is_empty() {
            r.permit(s, w, 2, now)?
        }
        self.auth(s, Who::Court, 6)?;
        if b.byte(4) != 0 {
            require(ms <= r.pause, 0x3846, 3)?;
            (r.paused_until, r.pause_used, r.pause_again) = stops::extend(
                now,
                ms,
                r.paused_until,
                r.pause_again,
                r.pause_used,
                r.pause_budget,
                r.pause_gap,
                false,
            )?;
            r.put_folded(s, w)?;
            self.note(s, 111, tx, &ZERO32, 0, u128::from(r.paused_until))?;
        }
        for (i, row) in b.list(5).iter().enumerate() {
            let account = row.as_uint().unwrap() as u8;
            let until = fund::account_pause(s, self.cx, w, account, ms).map_err(|e| at(i, e, 5))?;
            self.note(s, 111, tx, &ZERO32, u64::from(account) + 1, u128::from(until))?
        }
        Ok(())
    }
    pub(super) fn pay(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        let b = self.body;
        r.permit(s, &self.w, 3, self.now)?;
        self.auth(s, Who::Court, 7)?;
        let (to, _) = recipient(s, b, 4)?;
        fund::account_court_pay(s, self.cx, &self.w, b.byte(3), &to, b.amount(6))?;
        self.note(s, 112, self.cx.tx_id, &to, b.ms(3), b.amount(6))
    }
    pub(super) fn finding(&self, s: &mut dyn StateWrite, r: &Reach) -> Result<(), Fail> {
        let b = self.body;
        let w = &self.w;
        let (c, serial, status, claim) = (b.byte(2), b.ms(3), b.byte(4), b.id(5));
        r.permit(s, w, 4, self.now)?;
        self.auth(s, Who::Court, 7)?;
        let k = subject_key(FINDING, w, c, serial);
        let old = Finding::load(s, &k)?.unwrap_or_default();
        if c != 0 {
            let class = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
            require(class.numbering != 0, 0x1002, 2)?;
            if serial != 0 {
                let uk = keys::unit(w, c, serial);
                require(class.numbering != 1 && exists(s, &uk)?, 0x1002, 3)?;
                if status != old.status || claim != old.claim {
                    let mut u = typed::get::<Unit, _>(s, &uk)?;
                    stops::bump(&mut u)?;
                    typed::put(s, &uk, &u)?;
                }
            }
        }
        Finding {
            status,
            claim,
            reference: b.id(6),
            act: *self.cx.tx_id,
            at: self.now,
            count: old.count.checked_add(1).ok_or(Fail::field(0x1008, 0))?,
        }
        .save(s, &k)?;
        self.event(s, c, serial, 113, self.cx.tx_id, &claim, b.ms(2) * 256 + b.ms(4), 0)
    }
}
