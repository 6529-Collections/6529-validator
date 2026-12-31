//! NF2b X-G. The extra always moves from the lot buyer to its seller.
//! An unpriced lot also uses this path. Only the receiver funds a gift.
use super::*;
use crate::handlers::nft::event::SENT;

#[derive(Clone)]
pub(super) struct Leg {
    pub work: B32,
    pub ci: u8,
    pub serial: u64,
    pub qty: u64,
    pub floor: u128,
}
impl Leg {
    pub const WIDTH: usize = 65;
    pub fn parse(v: &Value) -> Result<Self, ExecError> {
        let [w, c, s, q, f] = v.as_struct().ok_or(BAD)? else { return Err(BAD) };
        Ok(Self {
            work: w.as_b32().ok_or(BAD)?,
            ci: c.as_uint().ok_or(BAD)? as u8,
            serial: s.as_uint().ok_or(BAD)? as u64,
            qty: q.as_uint().ok_or(BAD)? as u64,
            floor: f.as_uint().ok_or(BAD)?,
        })
    }
    pub fn encode(&self, v: &mut Vec<u8>) {
        v.extend(self.work);
        v.push(self.ci);
        v.extend(self.serial.to_be_bytes());
        v.extend(self.qty.to_be_bytes());
        v.extend(self.floor.to_be_bytes());
    }
    pub fn decode(v: &[u8]) -> Result<Self, ExecError> {
        if v.len() != Self::WIDTH {
            return Err(BAD);
        }
        Ok(Self {
            work: v[..32].try_into().map_err(|_| BAD)?,
            ci: v[32],
            serial: u64::from_be_bytes(v[33..41].try_into().map_err(|_| BAD)?),
            qty: u64::from_be_bytes(v[41..49].try_into().map_err(|_| BAD)?),
            floor: u128::from_be_bytes(v[49..].try_into().map_err(|_| BAD)?),
        })
    }
    pub fn check(
        &self,
        s: &dyn StateView,
        cx: &Cx<'_>,
        allow_any: bool,
        field: u32,
        pos: u32,
    ) -> Result<(bool, u128), Fail> {
        let err = |c| rule(c, field, pos);
        let wk = keys::work(&self.work);
        let ck = keys::nft_class(&self.work, self.ci);
        if !records::exists(s, &wk)? || !records::exists(s, &ck)? {
            return Err(err(codes::NOT_FOUND));
        }
        let w = typed::get::<Work, _>(s, &wk)?;
        let c = typed::get::<NftClass, _>(s, &ck)?;
        if retired(cx.params, &w.birth_currency) {
            return Err(err(codes::WORK_RETIRED));
        }
        if w.status != Work::OPEN {
            return Err(err(codes::WORK_NOT_OPEN));
        }
        if c.binding != no::binding::FREE {
            return Err(err(0x3418));
        }
        if c.pay_asset != ZERO32 && c.pay_asset != cx.params.currency_asset {
            return Err(err(0x3409));
        }
        if c.patron_bps != 0 {
            return Err(err(0x349e));
        }
        let individual = c.numbering != no::numbering::NONE;
        if individual {
            if !matches!(c.numbering, no::numbering::AT_MINT | 3) || self.qty != 1 || self.serial == 0 && !allow_any {
                return Err(err(codes::UNIT_STATE));
            }
            if self.serial == 0 {
                if !accepts_any(s, cx, &self.work, &w)? {
                    return Err(err(0x3448));
                }
            } else {
                let uk = keys::unit(&self.work, self.ci, self.serial);
                if !records::exists(s, &uk)? {
                    return Err(err(codes::NOT_FOUND));
                }
                let u = typed::get::<Unit, _>(s, &uk)?;
                if u.status == Unit::BURNED {
                    return Err(err(codes::UNIT_STATE));
                }
                if u.vault_hash != ZERO32 {
                    return Err(err(0x3481));
                }
            }
        } else if self.serial != 0 {
            return Err(err(codes::UNIT_STATE));
        }
        let t = if c.next_resale_ms != 0 && cx.block.time_ms >= c.next_resale_ms { &c.next_resale } else { &c.resale };
        let amount = match c.gift_rule {
            no::gift::FREE => 0,
            no::gift::FALLBACK if t.base == no::resale_base::PRICE || t.price_rate_bps != 0 => return Err(err(0x3440)),
            no::gift::FALLBACK => c
                .gift_fee
                .checked_mul(u128::from(self.qty))
                .filter(|n| *n <= market_ext::MAX)
                .ok_or_else(|| err(codes::INSUFFICIENT_BALANCE))?,
            _ => return Err(err(0x3419)),
        };
        Ok((individual, amount))
    }
    pub fn lock(
        &self,
        s: &mut dyn StateWrite,
        who: &B32,
        id: &B32,
        b: &Block,
        cause: &B32,
        take: Option<&Params>,
    ) -> Result<(), Fail> {
        if self.serial == 0 {
            let key = keys::holding(&self.work, self.ci, who);
            let mut h = typed::get::<Holding, _>(&*s, &key)?;
            if take.is_some() {
                if h.quantity.saturating_sub(h.granted).saturating_sub(h.locked) < self.qty {
                    return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 8));
                }
                h.locked += self.qty;
            } else {
                h.locked = h.locked.checked_sub(self.qty).ok_or(BAD)?;
            }
            typed::put(s, &key, &h)?;
        } else {
            let key = keys::unit(&self.work, self.ci, self.serial);
            let mut u = typed::get::<Unit, _>(&*s, &key)?;
            if let Some(p) = take {
                if u.holder != *who || u.status != Unit::HELD || lock_flags(p, u.flags) & !Unit::PRIMARY_PENDING != 0 {
                    return Err(Fail::field(codes::UNIT_STATE, 8));
                }
                u.flags = lock_flags(p, u.flags) | LOCKED;
                u.lock_ref = *id;
            } else {
                if u.lock_ref != *id || u.flags & LOCKED == 0 {
                    return Err(BAD.into());
                }
                u.flags &= !LOCKED;
                u.lock_ref = ZERO32;
            }
            u.history_root = event_root(
                &u.history_root,
                if take.is_some() { event::LISTED } else { event::UNLISTED },
                b.time_ms,
                cause,
                who,
                id,
                class_quantity(self.ci, 1),
                0,
            );
            typed::put(s, &key, &u)?;
        }
        Ok(())
    }
    pub fn pay(&self, s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, amount: u128) -> Result<(), Fail> {
        if amount > 0 {
            let resale = typed::get::<Split, _>(&*s, &keys::split(&self.work, split::RESALE))?;
            if resale.shares.is_empty() {
                return Err(BAD.into());
            }
            pay_shares(
                s,
                id,
                &cx.params.currency_asset,
                &resale.shares.iter().collect::<Vec<_>>(),
                amount,
                10000,
                cx.block.height,
            )?;
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn deliver(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        id: &B32,
        from: &B32,
        to: &B32,
        locked: bool,
        index: u32,
        amount: u128,
    ) -> Result<(), Fail> {
        let now = cx.block.time_ms;
        let wk = keys::work(&self.work);
        let mut work = typed::get::<Work, _>(&*s, &wk)?;
        let class = typed::get::<NftClass, _>(&*s, &keys::nft_class(&self.work, self.ci))?;
        if chain_tx::actions::active(cx.params) && class.binding != no::binding::FREE {
            return Err(Fail::field(0x3418, 1));
        }
        let mut giver = Holder::read(&*s, &self.work, self.ci, &work, from)?;
        let mut receiver = Holder::read(&*s, &self.work, self.ci, &work, to)?;
        let uk = keys::unit(&self.work, self.ci, self.serial);
        let tag = class_quantity(self.ci, self.qty);
        let sent = |root: &B32| event_root(root, SENT, now, cx.tx_id, from, to, tag, amount);
        let (primary, basis, unit) = if self.serial == 0 {
            let h = &mut giver.holding;
            if locked {
                h.locked = h.locked.checked_sub(self.qty).ok_or(BAD)?;
            }
            if h.quantity.saturating_sub(h.granted).saturating_sub(h.locked) < self.qty {
                return Err(Fail::field(codes::INSUFFICIENT_HOLDING, 1));
            }
            let basis = h.avg_basis;
            (giver.take_marks(self.qty), basis, None)
        } else {
            let mut u = typed::get::<Unit, _>(&*s, &uk)?;
            if u.status != Unit::HELD
                || u.holder != *from
                || lock_flags(cx.params, u.flags) & !Unit::PRIMARY_PENDING != if locked { LOCKED } else { 0 }
                || locked && u.lock_ref != *id
            {
                return Err(Fail::field(codes::UNIT_STATE, 1));
            }
            u.flags = lock_flags(cx.params, u.flags);
            if locked {
                u.lock_ref = ZERO32;
                u.flags &= !LOCKED;
                u.history_root = event_root(&u.history_root, event::UNLISTED, now, cx.tx_id, from, id, tag, 0);
            }
            (u64::from(u.flags & Unit::PRIMARY_PENDING != 0), u.basis, Some(u))
        };
        if basis < self.floor {
            return Err(if locked { rule(0x3446, 4, index) } else { Fail::field(0x3446, 1) });
        }
        if primary > 0 && !creator_side(&*s, to, &work, cx.params.heirs)?.0 {
            return Err(Fail::field(0x3440, 1));
        }
        if self.serial == 0 && high::active(cx.params, &class, now) {
            use crate::handlers::nft::lots;
            let given = lots::take(&mut giver.holding, self.qty, true)?;
            lots::acquire(&mut receiver.holding, given, self.qty, basis)?;
        }
        giver.dispose(self.qty, now)?;
        receiver.acquire(self.qty, now, basis)?;
        if let Some(mut u) = unit {
            leave(&mut u, now);
            u.holder = *to;
            u.acquired_ms = now;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.nonce += 1;
            u.history_root = sent(&u.history_root);
            typed::put(s, &uk, &u)?;
        } else {
            receiver.holding.primary_qty += primary;
            work.provenance_root = sent(&work.provenance_root);
            typed::put(s, &wk, &work)?;
        }
        giver.write_class(s, &self.work, self.ci, &work, &class)?;
        receiver.write_class(s, &self.work, self.ci, &work, &class)?;
        Ok(())
    }
}
