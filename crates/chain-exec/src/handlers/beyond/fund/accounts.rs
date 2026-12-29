//! Shared custody rules for NF7, NF8 and NF9.
use super::*;

fn count_key() -> Vec<u8> {
    keys::KeyBuilder::new(0x1b4a).build()
}
fn list_key(n: u64) -> Vec<u8> {
    keys::KeyBuilder::new(0x1b49).u64(n).build()
}

pub(crate) fn retirement_count(s: &dyn StateView) -> Result<u64, ExecError> {
    Ok(stored(s, &count_key())?.unwrap_or(0))
}

/// A refused draft can leave an index position with no account or balance.
/// The immutable list entry alone identifies the holder to visit.
pub(crate) fn retirement_holder(s: &dyn StateView, n: u64) -> Result<B32, ExecError> {
    let entry = stored::<ListEntry>(s, &list_key(n))?.ok_or(ExecError::Invariant("missing NFT account index"))?;
    if entry.work == ZERO32 || entry.index == 0 {
        return Err(ExecError::Invariant("invalid NFT account index"));
    }
    Ok(id(&entry.work, entry.index))
}

pub fn account_exists(s: &dyn StateView, w: &B32, index: u8) -> Result<bool, Fail> {
    Ok(exists(s, &key(ACCOUNT, w, index))?)
}
pub fn account_class(s: &dyn StateView, w: &B32, index: u8) -> Result<u8, Fail> {
    Ok(read::<Account>(s, &key(ACCOUNT, w, index))?.ok_or(Fail::field(0x3881, 2))?.class)
}

pub(super) fn account(s: &dyn StateView, w: &B32, i: u8) -> Result<Account, Fail> {
    read_account(s, w, i, None)
}

// The deletion walk keeps the account and its gross counters. Only this
// specific change of currency retires its balance. A missing live balance
// never establishes retirement.
fn read_account(s: &dyn StateView, w: &B32, i: u8, at: Option<&Cx>) -> Result<Account, Fail> {
    let a = load::<Account>(s, &key(ACCOUNT, w, i), 2)?;
    let retired =
        at.is_some_and(|cx| cx.params.currency_asset == ids::asset_6529() && a.asset == ids::asset_fake6529());
    if a.paid_out > a.paid_in
        || a.reserved > a.balance()
        || (!retired && a.balance() != money::balance(s, HolderKind::Escrow, &id(w, i), &a.asset)?)
    {
        return Err(ExecError::Invariant("NFT account custody mismatch").into());
    }
    Ok(a)
}

// Run the operation's earlier checks on the retained terms. Never hand
// a retired account to a payment path, even before the walk reaches it.
pub(super) fn payout_account<T>(
    s: &dyn StateView,
    cx: &Cx,
    w: &B32,
    i: u8,
    check_terms: impl FnOnce(&Account) -> Result<T, Fail>,
) -> Result<(Account, T), Fail> {
    let a = read_account(s, w, i, Some(cx))?;
    let info = check_terms(&a)?;
    a.active(cx, &a.asset, 2)?;
    Ok((a, info))
}
pub(super) fn escrow(s: &dyn StateView, w: &B32, i: u8) -> Result<Escrow, Fail> {
    read(s, &key(ESCROW, w, i))?.ok_or(Fail::field(0x3881, 2))
}
pub(super) fn ordered(s: &dyn StateView, w: &B32, i: u8, a: &Account) -> Result<bool, Fail> {
    Ok(a.out & ORDERED == 0 || exists(s, &key(ORDER, w, i))?)
}
pub(super) fn supply(s: &dyn StateView, w: &B32, c: u8) -> Result<u64, Fail> {
    let cl = typed::get::<NftClass, _>(s, &keys::nft_class(w, c))?;
    let mut q = cl.minted.checked_sub(cl.burned).ok_or(ExecError::Invariant("class burn count"))?;
    if let Some((_, e)) = covering(s, w, c)? {
        if e.mode == STAKES && e.status == SETTLED {
            q = q.checked_add(e.cover(c)?.staked).ok_or(Fail::field(0x1006, 0))?;
        }
    }
    Ok(q)
}
pub(super) fn wallet_owner(s: &dyn StateView, a: &B32) -> Result<B32, Fail> {
    let raw = word_address(a).ok_or(Fail::field(0x100f, 0))?;
    money::bound_to(s, &raw)?.ok_or(Fail::field(0x100f, 0))
}

impl Account {
    pub(super) fn balance(&self) -> u128 {
        self.paid_in - self.paid_out
    }
    pub(super) fn loose(&self) -> u128 {
        self.balance() - self.reserved
    }
    pub(super) fn free(&self, s: &dyn StateView, w: &B32, q: u64) -> Result<u128, Fail> {
        let mut n = self.loose();
        if self.out & REDEEM != 0 {
            let quantity = supply(s, w, self.class)?.saturating_sub(q);
            n = n.saturating_sub(self.face.saturating_mul(quantity.into()));
        }
        Ok(n)
    }
    pub(super) fn active(&self, cx: &Cx, asset: &B32, f: u32) -> Result<(), Fail> {
        need(self.asset == *asset && *asset == cx.params.currency_asset, 0x3882, f)
    }
    pub(super) fn paused(&self, s: &dyn StateView, w: &B32, now: u64) -> Result<bool, Fail> {
        Ok(now < self.until || roles::work_flags(s, w, now)? & 64 != 0)
    }
    pub(super) fn save(&self, s: &mut dyn StateWrite, w: &B32, i: u8) -> Result<(), Fail> {
        write(s, &key(ACCOUNT, w, i), self)
    }
    pub(super) fn credit(&mut self, s: &mut dyn StateWrite, w: &B32, i: u8, n: u128) -> Result<(), Fail> {
        need(ordered(s, w, i, self)?, 0x3885, 2)?;
        if n > 0 {
            self.paid_in = plus(self.paid_in, n)?;
            money::credit(s, HolderKind::Escrow, &id(w, i), &self.asset, n)?;
            self.save(s, w, i)?;
        }
        Ok(())
    }
    pub(super) fn debit(
        &mut self,
        s: &mut dyn StateWrite,
        w: &B32,
        i: u8,
        n: u128,
        reserved: bool,
    ) -> Result<(), Fail> {
        if n == 0 {
            return Ok(());
        }
        if reserved {
            self.reserved = self.reserved.checked_sub(n).ok_or(Fail::field(0x3884, 2))?;
        } else {
            need(n <= self.loose(), 0x3884, 2)?;
        }
        self.paid_out = plus(self.paid_out, n)?;
        money::debit(s, HolderKind::Escrow, &id(w, i), &self.asset, n)?;
        self.save(s, w, i)
    }
    pub(super) fn deposit(&mut self, s: &mut dyn StateWrite, w: &B32, i: u8, p: &B32, n: u128) -> Result<(), Fail> {
        need(ordered(s, w, i, self)?, 0x3885, 2)?;
        need(n <= money::balance(s, HolderKind::Principal, p, &self.asset)?, 0x1007, 0)?;
        money::debit(s, HolderKind::Principal, p, &self.asset, n)?;
        self.credit(s, w, i, n)
    }
    pub(super) fn send(
        &mut self,
        s: &mut dyn StateWrite,
        w: &B32,
        i: u8,
        p: &B32,
        n: u128,
        reserved: bool,
    ) -> Result<(), Fail> {
        if n == 0 {
            return Ok(());
        }
        let h = heir(s, p)?;
        self.debit(s, w, i, n, reserved)?;
        money::credit(s, HolderKind::Principal, &h, &self.asset, n)?;
        Ok(())
    }
    pub(super) fn terms(cx: &Cx, f: Args<'_>, base: usize) -> Self {
        Self {
            opener: cx.header.principal,
            opened: cx.block.time_ms,
            pause: f.t(base),
            budget: f.t(base + 1),
            gap: f.t(base + 2),
            reach: f.u(base + 3),
            court_cap: f.n(base + 4),
            terms: f.w(base + 5),
            ..Self::default()
        }
    }
    pub(super) fn create(&self, s: &mut dyn StateWrite, w: &B32, i: u8) -> Result<(), Fail> {
        self.save(s, w, i)?;
        // NF9.9 lists only accounts denominated in the original currency.
        // The retirement walk uses this index after a currency change.
        if self.asset == ids::asset_fake6529() {
            let n = retirement_count(s)?;
            write(s, &list_key(n), &ListEntry { work: *w, index: i })?;
            write(s, &count_key(), &n.checked_add(1).ok_or(Fail::field(0x1006, 0))?)?;
        }
        Ok(())
    }
}

pub fn account_credit(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    i: u8,
    from: &B32,
    asset: &B32,
    amount: u128,
) -> Result<(), Fail> {
    let mut a = account(s, w, i)?;
    a.active(cx, asset, 2)?;
    need(a.kind == 1, 0x3881, 2)?;
    a.deposit(s, w, i, from, amount)
}
pub(super) fn open(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>, wr: &Work) -> Result<(), Fail> {
    let i = f.u(2);
    need(!account_exists(s, w, i)?, 0x3880, 2)?;
    let a = Account {
        class: f.u(3),
        kind: f.u(4),
        asset: f.w(5),
        out: f.n(6) as u16,
        required: f.n(7),
        required_by: f.t(8),
        drawer: f.w(9),
        drawer_party: f.u(10),
        draw_after: f.u(11),
        delay: f.t(12),
        draw_cap: f.n(13),
        face: f.n(14),
        redeem_from: f.t(15),
        mask: f.n(16) as u32,
        ..Account::terms(cx, f, 17)
    };
    a.active(cx, &a.asset, 5)?;
    if a.class != 0 && a.class <= wr.class_count {
        need(a.asset == home(&class(s, w, a.class, 3)?, wr), 0x3882, 5)?;
    }
    if a.mask != 0 {
        need(a.mask & !machine::work_masks(s, w)?.0 == 0, 0x388c, 16)?;
    }
    if a.drawer != ZERO32 {
        principal(s, &a.drawer, 9)?;
    }
    a.create(s, w, i)?;
    event(s, cx, w, 136, &cx.header.principal, &id(w, i), i.into(), 0)
}

pub(super) fn pay(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let (i, n) = (f.u(2), f.n(4));
    let mut a = account(s, w, i)?;
    a.active(cx, &f.w(3), 3)?;
    let gap = if a.kind == 2 {
        let e = escrow(s, w, i)?;
        if e.status == REFUNDING {
            e.outstanding.saturating_sub(e.pool)
        } else {
            0
        }
    } else {
        0
    };
    need(n >= 10u128.pow(18) || n == gap, 0x3492, 4)?;
    if a.kind == 1 && a.out & 6 != 0 && a.out & (ORDERED | DRAW | REVOKE) == 0 && a.reach == 0 {
        need(supply(s, w, a.class)? > 0, 0x3493, 2)?;
    }
    if a.kind == 2 {
        let mut e = escrow(s, w, i)?;
        need(e.status == REFUNDING, 0x388b, 2)?;
        need(n <= gap, 0x3884, 4)?;
        e.pool = plus(e.pool, n)?;
        a.reserved = plus(a.reserved, n)?;
        write(s, &key(ESCROW, w, i), &e)?;
    }
    a.deposit(s, w, i, &cx.header.principal, n)?;
    event(s, cx, w, 137, &cx.header.principal, &id(w, i), i.into(), n)
}
pub(super) fn draw(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let (i, mode, now) = (f.u(2), f.u(3), cx.block.time_ms);
    let mut a = account(s, w, i)?;
    need(a.out & DRAW != 0, 0x3881, 2)?;
    let p =
        if a.drawer_party != 0 { authority::party_principal(s, w, a.drawer_party, now)? } else { heir(s, &a.drawer)? };
    need(p == cx.header.principal, 0x1004, 2)?;
    if mode != 3 && a.draw_after != 0 {
        need(!power(s, w, a.draw_after, now)?, 0x3888, 2)?
    }
    let n = match mode {
        1 => {
            need(a.pending == 0, 0x3888, 2)?;
            need(a.draw_cap == 0 || f.n(4) <= a.draw_cap.saturating_sub(a.drawn), 0x3889, 4)?;
            a.pending = f.n(4);
            a.draw_at = now.saturating_add(a.delay);
            a.pending
        }
        2 => {
            need(a.pending > 0 && now >= a.draw_at, 0x3888, 2)?;
            need(!a.paused(s, w, now)?, 0x3883, 2)?;
            a.active(cx, &a.asset, 2)?;
            let n = a.pending.min(a.free(s, w, 0)?);
            need(n > 0, 0x3884, 2)?;
            a.send(s, w, i, &p, n, false)?;
            a.drawn = plus(a.drawn, n)?;
            n
        }
        _ => {
            need(a.pending > 0, 0x100c, 2)?;
            a.pending
        }
    };
    if mode != 1 {
        a.pending = 0;
        a.draw_at = 0;
    }
    a.save(s, w, i)?;
    event(s, cx, w, 138, &p, &id(w, i), mode.into(), n)
}

pub(super) fn qty(f: Args<'_>, idx: usize, cl: &NftClass) -> Result<u64, Fail> {
    let q = f.t(idx);
    let serials = f.rows(idx + 1);
    need((cl.numbering == 1) == (q != 0), 0x341a, idx as u32)?;
    Ok(if q != 0 { q } else { serials.len() as u64 })
}
pub(super) fn burn(
    s: &mut dyn StateWrite,
    cx: &Cx,
    w: &B32,
    c: u8,
    q: u64,
    serials: &[Value],
    field: u32,
) -> Result<(), Fail> {
    let wallet = word_address(&cx.header.key_id).ok_or(Fail::field(0x1004, 0))?;
    let p = address_word(&wallet);
    // The holder can always seek a burning refund on a bound identity.
    // An exit, or a refund after release, is an ordinary paid burn.
    let ask = if field == 6
        && crate::handlers::nft_rights::effective_binding(s, cx, w, c, &class(s, w, c, 3)?)?
            == chain_tx::nft_ops::binding::IDENTITY
    {
        court::Leave::Burn
    } else {
        court::Leave::BurnPaid
    };
    for j in 0..serials.len().max(1) {
        let serial = serials.get(j).and_then(Value::as_uint).unwrap_or(0) as u64;
        let quantity = if serial == 0 { q } else { 1 };
        court::checked_leave(s, cx, w, c, serial, &p, quantity, cx.block.time_ms, ask)?;
        if serial != 0 {
            let u = typed::get::<Unit, _>(s, &keys::unit(w, c, serial))?;
            check(u.status == Unit::HELD && u.holder == p, 0x341a, field, j)?;
            check(u.vault_hash == ZERO32, 0x3481, field, j)?;
            check(u.seed_state != 1, 0x345d, field, j)?;
        }
        limit_ordinary(s, cx, w, c, Some(&p), None, quantity)?;
        roles::before_burn(s, cx, w, c, serial, quantity, &p)?;
        let op = chain_tx::nft_ops::NftBurn { work_id: *w, class_index: c, serial, quantity };
        nft::burn_for_wallet(s, cx, &op, &wallet)?;
    }
    Ok(())
}
pub(super) fn exit(s: &mut dyn StateWrite, cx: &Cx, w: &B32, f: Args<'_>) -> Result<(), Fail> {
    let (c, mode) = (f.u(2), f.u(3));
    let cl = class(s, w, c, 2)?;
    check_ordinary(s, cx, w, c, 0x140a)?;
    let q = qty(f, 4, &cl)?;
    let total = supply(s, w, c)?;
    need(q != 0 && q <= total, 0x3405, 4)?;
    let p = cx.header.principal;
    let mut paid = Vec::new();
    for (j, row) in f.rows(6).iter().enumerate() {
        let x = Args::new(row)?;
        let i = x.u(1);
        check(account_exists(s, w, i)?, 0x1002, 6, j)?;
        let (mut a, ()) = payout_account(s, cx, w, i, |a| {
            check(a.class == c && a.out & (1 << mode) != 0, 0x3881, 6, j)?;
            check(a.asset == cx.params.currency_asset, 0x3882, 6, j)
        })?;
        let mut amount = ratio(a.loose(), q.into(), total.into())?;
        if mode == 2 {
            check(
                cx.block.time_ms >= a.redeem_from
                    || state_matches(a.mask, roles::work_state_at(s, w, cx.block.time_ms)?.0),
                0x388a,
                6,
                j,
            )?;
            amount = amount.min(a.face.saturating_mul(q.into()));
        }
        check(amount >= x.n(2), 0x3884, 6, j)?;
        if amount > 0 {
            a.send(s, w, i, &p, amount, false)?;
            paid.push((i, amount));
        }
    }
    crate::handlers::nft_rights::pot::fold(s, cx, w, c)?;
    burn(s, cx, w, c, q, f.rows(5), 5)?;
    for (i, n) in paid {
        event(s, cx, w, 139, &p, &id(w, i), c.into(), n)?;
    }
    Ok(())
}

pub fn account_free(s: &dyn StateView, cx: &Cx, w: &B32, i: u8, q: u64) -> Result<u128, Fail> {
    need(account_exists(s, w, i)?, 0x3881, 2)?;
    let (a, ()) = payout_account(s, cx, w, i, |a| need(a.out & REVOKE != 0, 0x3881, 2))?;
    a.free(s, w, q)
}
pub fn account_pause(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, ms: u64) -> Result<u64, Fail> {
    let mut a = account(s, w, i)?;
    let now = cx.block.time_ms;
    need(a.out & COURT != 0 && a.pause != 0, 0x3881, 2)?;
    if now >= a.again {
        a.used = 0
    }
    let end = now.saturating_add(ms);
    let added = end.saturating_sub(now.max(a.until));
    need(ms <= a.pause && added > 0 && added <= a.budget.saturating_sub(a.used), 0x3886, 2)?;
    a.until = end;
    a.used += added;
    a.again = end.saturating_add(a.gap);
    a.save(s, w, i)?;
    event(s, cx, w, 151, cx.tx_id, &id(w, i), 1, end.into())?;
    Ok(end)
}
pub fn account_unpause(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8) -> Result<(), Fail> {
    // A court can release a pause on a retired work. It moves no money.
    let mut a = read_account(s, w, i, Some(cx))?;
    let now = cx.block.time_ms;
    need(a.out & COURT != 0, 0x3881, 2)?;
    if a.until > now {
        a.used = a.used.saturating_sub(a.until - now);
        a.until = now;
        a.save(s, w, i)?;
        event(s, cx, w, 151, cx.tx_id, &id(w, i), 2, now.into())?;
    }
    Ok(())
}
pub fn account_court_pay(s: &mut dyn StateWrite, cx: &Cx, w: &B32, i: u8, to: &B32, n: u128) -> Result<(), Fail> {
    let (mut a, ()) = payout_account(s, cx, w, i, |a| need(a.out & COURT != 0 && a.reach != 0, 0x3881, 2))?;
    let p = principal(s, to, 3)?;
    need(n > 0 && n <= a.court_cap.saturating_sub(a.court_paid), 0x3886, 2)?;
    a.court_paid += n;
    if a.kind == 2 {
        let e = escrow(s, w, i)?;
        if a.reach == 1 {
            need(e.status == OPEN && a.court_paid <= e.bond, 0x3886, 2)?;
        }
        if e.status == OPEN {
            need(e.within(a.court_paid, 0)?, 0x3886, 2)?;
        }
    }
    need(n <= a.free(s, w, 0)?, 0x3884, 2)?;
    a.send(s, w, i, &p, n, false)?;
    event(s, cx, w, 152, cx.tx_id, &p, i.into(), n)
}
