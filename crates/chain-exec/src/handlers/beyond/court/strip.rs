use super::*;
use crate::handlers::{
    market,
    nft_rights::{
        book, locks,
        vault::{self, Entry, Vault},
    },
};
use chain_tx::nft_rights::Item;

fn unit(s: &dyn StateView, i: Item) -> Result<Unit, Fail> {
    Ok(typed::get::<Unit, _>(s, &keys::unit(&i.work, i.class, i.serial))?)
}

fn vault(s: &dyn StateView, i: Item) -> Result<Vault, Fail> {
    Vault::load_for(s, i, unit(s, i)?.vault_hash, true)
}

fn free(s: &dyn StateView, i: Item, wallet: &B32) -> Result<u64, Fail> {
    let h = typed::get::<Holding, _>(s, &keys::holding(&i.work, i.class, wallet))?;
    Ok(h.quantity.saturating_sub(h.locked).saturating_sub(h.granted))
}

fn uid(i: Item) -> B32 {
    market::unit_id(&i.work, i.class, i.serial)
}

impl Action<'_, '_> {
    fn returning(&self, s: &mut dyn StateWrite, parent: Item, e: Entry, from: &B32) -> Result<(), Fail> {
        let i = e.child;
        let now = self.now;
        let class_key = keys::nft_class(&i.work, i.class);
        let mut class = typed::get::<NftClass, _>(s, &class_key)?;
        let mut w = work(s, &i.work)?;
        let mut recipient = nft::Holder::read(s, &i.work, i.class, &w, from)?;
        let n = (if i.serial == 0 { 3 } else { 2 }) << 56 | (u64::from(i.class) << 8) | u64::from(e.slot);
        let event = |root: &B32, id: &B32| nft::event_root(root, 59, now, self.cx.tx_id, from, id, n, e.q.into());
        if i.serial == 0 {
            recipient.acquire(e.q, now, e.basis)?;
            w.provenance_root = event(&w.provenance_root, &uid(parent));
            typed::put(s, &keys::work(&i.work), &w)?;
        } else {
            let mut u = unit(s, i)?;
            if u.status != 5 || u.lock_ref != uid(parent) || e.hash != u.vault_hash {
                return Err(corrupt());
            }
            recipient.acquire_for(1, now, u.basis, &class, i.serial)?;
            u.holder = *from;
            u.status = Unit::HELD;
            u.lock_ref = ZERO32;
            u.holder_count = u.holder_count.saturating_add(1);
            u.transfer_count = u.transfer_count.saturating_add(1);
            u.acquired_ms = now;
            refresh_hints(s, i, &mut u, now)?;
            stops::bump(&mut u)?;
            u.history_root = event(&u.history_root, &uid(parent));
            typed::put(s, &keys::unit(&i.work, i.class, i.serial), &u)?;
            vault::set_parent(s, i, None)?;
        }
        class.excluded_qty = class.excluded_qty.checked_sub(e.q).ok_or_else(corrupt)?;
        recipient.write_class(s, &i.work, i.class, &w, &class)?;
        typed::put(s, &class_key, &class)?;
        let mut top = unit(s, parent)?;
        let other = if i.serial == 0 { i.work } else { uid(i) };
        top.history_root = event(&top.history_root, &other);
        typed::put(s, &keys::unit(&parent.work, parent.class, parent.serial), &top)?;
        Ok(())
    }

    fn unplace(&self, s: &mut dyn StateWrite, i: Item, id: &B32, from: &B32) -> Result<(), Fail> {
        let u = unit(s, i)?;
        require(u.status == 5 && u.lock_ref == *id, 0x1002, 0)?;
        let parent = vault::parent_of(s, i, &u)?;
        require(parent.work == self.w, 0x1002, 0)?;
        let mut v = vault(s, parent)?;
        let pos = v.entries.iter().position(|e| e.child == i).ok_or_else(corrupt)?;
        self.returning(s, parent, v.entries.remove(pos), from)?;
        vault::update(s, parent, v, 0, self.now)
    }

    fn empty_vault(&self, s: &mut dyn StateWrite, parent: Item, from: &B32, keep: &[Item]) -> Result<(), Fail> {
        let mut v = vault(s, parent)?;
        if v.entries.is_empty() {
            return Ok(());
        }
        let mut held = vec![];
        for mut e in std::mem::take(&mut v.entries) {
            if keep.contains(&e.child) {
                let child = unit(s, e.child)?;
                if child.status != 5 || child.lock_ref != uid(parent) {
                    return Err(corrupt());
                }
                e.hash = child.vault_hash;
                e.height = 0;
                held.push(e);
            } else {
                self.returning(s, parent, e, from)?;
            }
        }
        v.entries = held;
        vault::update(s, parent, v, 0, self.now)
    }

    fn listed(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        from: &B32,
        to: Option<&B32>,
        kind: u8,
        id: &B32,
    ) -> Result<(), Fail> {
        let i = t.item(&self.w);
        if t.pooled() {
            require(free(s, i, from)? < t.q, 0x1002, 0)?
        }
        match kind {
            1 => {
                if !t.pooled() {
                    let u = unit(s, i)?;
                    require(u.flags & market::LOCKED != 0 && u.lock_ref == *id, 0x1002, 0)?;
                }
                market::extended::court_strip(s, self.cx, i, from, id)
            }
            2 if t.pooled() => {
                let lock = roles::pooled_vote_lock(s, &self.w, t.c, from)?;
                require(lock == *id && lock != ZERO32, 0x1002, 0)?;
                let gap = t.q.saturating_sub(free(s, i, from)?);
                let q = gap.min(roles::pooled_vote_quantity(s, &self.w, t.c, from)?);
                require(q != 0, 0x1002, 0)?;
                roles::pooled_strip(s, &self.w, t.c, from, to, q, self.now, self.cx.tx_id, 0)
            }
            2 => locks::court_strip(s, self.cx, i, id, from),
            3 if t.pooled() => crate::handlers::nft_rights::pool::court_strip(s, self.cx, i, from, id),
            3 => book::court_strip(s, self.cx, i, from, id),
            4 if !t.pooled() => self.unplace(s, i, id, from),
            _ => Err(Fail::field(0x1002, 0)),
        }
    }

    pub(super) fn strip(
        &self,
        s: &mut dyn StateWrite,
        t: Target,
        from: &B32,
        to: Option<&B32>,
        pos: usize,
        keep: &[Item],
    ) -> Result<(), Fail> {
        let item = t.item(&self.w);
        let tx = self.cx.tx_id;
        let revoke = to.is_none();
        if !t.pooled() {
            let u = unit(s, item)?;
            if u.status == Unit::PENDING {
                let k = keys::receipt(&u.lock_ref);
                let r = typed::get_present::<Receipt, _>(s, &k, "a pending unit's receipt")?;
                require(
                    r.sender == *from
                        && r.work_id == self.w
                        && r.class_index == t.c
                        && r.serial == t.serial
                        && r.quantity == 1,
                    0x341a,
                    3,
                )?;
                require(u.nonce != u64::MAX, 0x1008, 3)?;
                nft::settle(s, self.now, tx, (&u.lock_ref, &r), from, None, Some(&self.cx.params.rules))?;
                self.event(s, t.c, t.serial, 114, tx, &ZERO32, 6, 0)?;
            }
        }
        let field = if revoke { 6 } else { 8 };
        let offset = usize::from(revoke);
        for (i, v) in self.body.list(field).iter().enumerate() {
            let row = Body::new(v);
            if revoke && usize::from(row.byte(1)) != pos {
                continue;
            }
            let kind = row.byte(offset + 1);
            let id = row.id(offset + 2);
            self.listed(s, t, from, to, kind, &id).map_err(|e| at(i, e, field as u32))?;
            self.event(s, t.c, t.serial, 114, tx, &id, kind.into(), 0)?;
        }
        if t.pooled() {
            return require(free(s, item, from)? >= t.q, 0x3405, 5);
        }
        let u = unit(s, item)?;
        let mask = if revoke { 0xff14 } else { 0xfe14 };
        require(u.status == Unit::HELD && u.holder == *from && u.flags & mask == 0, 0x341a, 3)?;
        require(u.seed_state != 1, 0x345d, 3)?;
        if u.vault_hash != ZERO32 {
            for child in keep {
                self.empty_vault(s, *child, from, &[])?
            }
            self.empty_vault(s, item, from, keep)?;
            self.event(s, t.c, t.serial, 114, tx, &ZERO32, 5, 0)?
        }
        Ok(())
    }
}
