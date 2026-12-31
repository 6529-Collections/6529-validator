//! NF4 ordinary unit and pooled vault entries. Asset balances have no
//! dedicated holder kind yet and remain closed in stateless validation.
use super::super::market::unit_id;
use super::*;
const LEGACY_VAULT: u16 = 0xe128;
const VAULT: u16 = 0x1744;
const LEGACY_VAULTABLE: u16 = 0xe129;
const VAULTED: u8 = 5;
mod anchors;
use crate::handlers::beyond::court;
pub(in crate::handlers) use anchors::candidates;

pub(super) fn legacy_class_key(work: &B32, class: u8) -> Vec<u8> {
    let mut k = key(LEGACY_VAULTABLE, work);
    k.push(class);
    k
}
/// Both active declaration versions commit to the same immutable bit.
/// Absence is a refusal. A previous flag cannot substitute for ClassTerms.
pub(in crate::handlers) fn class_enabled(s: &dyn StateView, work: &B32, class: u8) -> Result<bool, Fail> {
    let Some(row) = get(s, &keys::class_terms(work, class))? else { return Ok(false) };
    Ok(identity::static_mask(&row)?.0 & 1 != 0)
}

/// The class declaration fixes eligibility for deposit.
pub fn declare_vaultable(s: &mut dyn StateWrite, cx: &Cx<'_>, work: B32, class: u8) -> Result<(), Fail> {
    require(enabled(&cx.params.rules), 0x0106, 0)?;
    checked_draft(s, cx, work, cx.header.principal, true)?;
    require(records::exists(s, &keys::nft_class(&work, class))?, 0x1002, 2)?;
    declaration_read(cx)?;
    require(!super::pot::exists(s, cx, &work, class)?, 0x010d, 35)?;
    declaration_read(cx)?;
    if chain_tx::actions::active(cx.params) {
        return identity::create_vaultable(s, &work, class);
    }
    let k = legacy_class_key(&work, class);
    require(get(s, &k)?.is_none(), 0x1003, 2)?;
    save(s, &k, Some(header(LEGACY_VAULTABLE)))
}
fn accepts(s: &dyn StateView, work: &B32, slot: u8, child: Item, family: u16) -> Result<(), Fail> {
    fn find(b: &[u8], slot: u8, child: Item, family: u16) -> Result<Option<bool>, u16> {
        let mut r = read(b, family)?;
        r.u16()?;
        r.u8()?;
        let n = r.u32()?;
        if n > 16 {
            return Err(1);
        }
        for _ in 0..n {
            let index = r.u8()?;
            let count = r.u32()?;
            if count > 4 {
                return Err(1);
            }
            let mut found = false;
            for _ in 0..count {
                found |= (r.b32()?, r.u8()?) == (child.work, child.class)
            }
            if slot == index {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    let b = get(s, &key(family, work))?.ok_or(Fail::field(0x3482, 4))?;
    let ok = find(&b, slot, child, family).map_err(|_| corrupt())?.ok_or(Fail::field(0x3482, 4))?;
    require(ok, 0x3482, 6)?;
    Ok(())
}
fn id(i: Item) -> B32 {
    unit_id(&i.work, i.class, i.serial)
}
fn vault_key(family: u16, item: Item) -> Vec<u8> {
    let mut k = key(family, &item.work);
    k.push(item.class);
    k.extend(item.serial.to_be_bytes());
    k
}
#[derive(Clone, Copy)]
pub(in crate::handlers) struct Entry {
    pub(in crate::handlers) child: Item,
    pub(in crate::handlers) q: u64,
    pub(in crate::handlers) basis: u128,
    pub(in crate::handlers) hash: B32,
    pub(in crate::handlers) height: u8,
    pub(in crate::handlers) slot: u8,
}
impl Entry {
    fn order(&self) -> (u8, B32, u8, u64) {
        let c = self.child;
        (if c.serial == 0 { 3 } else { 2 }, c.work, c.class, c.serial)
    }
    fn encode(&self, b: &mut Vec<u8>) {
        let (kind, work, class, serial) = self.order();
        b.push(kind);
        b.extend(work);
        b.push(class);
        b.extend(serial.to_be_bytes());
        b.extend(u128::from(self.q).to_be_bytes());
        b.extend(self.basis.to_be_bytes());
        b.extend(self.hash);
        b.extend([self.height, self.slot]);
    }
    fn read(r: &mut Reader<'_>) -> Result<Self, u16> {
        let kind = r.u8()?;
        let child = Item { work: r.b32()?, class: r.u8()?, serial: r.u64()? };
        let q = u64::try_from(r.u128()?).map_err(|_| 1u16)?;
        let e = Self { child, q, basis: r.u128()?, hash: r.b32()?, height: r.u8()?, slot: r.u8()? };
        if kind != e.order().0
            || q == 0
            || e.height >= 2
            || kind == 2 && q != 1
            || kind == 3 && (e.height != 0 || e.slot != 0)
        {
            return Err(1);
        }
        Ok(e)
    }
}
#[derive(Default)]
pub(in crate::handlers) struct Vault {
    pub(in crate::handlers) seq: u64,
    pub(in crate::handlers) entries: Vec<Entry>,
}
impl Vault {
    pub(in crate::handlers) fn height(&self) -> u8 {
        self.entries.iter().map(|e| e.height + 1).max().unwrap_or(0)
    }
    fn entries_from(mut r: Reader<'_>) -> Result<Self, u16> {
        let height = r.u8()?;
        let seq = r.u64()?;
        let n = r.u32()?;
        if !(1..=32).contains(&n) {
            return Err(1);
        }
        let entries = (0..n).map(|_| Entry::read(&mut r)).collect::<Result<_, _>>()?;
        r.finish()?;
        let v = Self { seq, entries };
        if height != v.height() || v.entries.windows(2).any(|p| p[0].order() >= p[1].order()) {
            return Err(1);
        }
        Ok(v)
    }
    fn packed(&self) -> Vec<u8> {
        let mut b = (self.entries.len() as u32).to_be_bytes().to_vec();
        for e in &self.entries {
            e.encode(&mut b)
        }
        b
    }
    pub(in crate::handlers) fn digest(&self, item: Item) -> B32 {
        if self.entries.is_empty() {
            return ZERO32;
        }
        Abi::tagged("6529.NftVault.v1")
            .bytes32(&id(item))
            .uint(self.entries.len() as u128)
            .hash_with_bytes(&self.packed())
    }
    fn load_v1(s: &dyn StateView, i: Item, hash: B32, family: u16) -> Result<Self, Fail> {
        let v = match get(s, &vault_key(family, i))? {
            None => Self::default(),
            Some(b) => read(&b, family).and_then(Self::entries_from).map_err(|_| corrupt())?,
        };
        if v.digest(i) != hash {
            return Err(corrupt().into());
        }
        Ok(v)
    }
    pub(in crate::handlers) fn load_for(s: &dyn StateView, i: Item, hash: B32, active: bool) -> Result<Self, Fail> {
        if active {
            return Ok(anchors::load(s, i, hash)?.0);
        }
        Self::load_v1(s, i, hash, LEGACY_VAULT)
    }
    fn save_legacy(self, s: &mut dyn StateWrite, i: Item) -> Result<(), Fail> {
        let k = vault_key(LEGACY_VAULT, i);
        if self.entries.is_empty() {
            return save(s, &k, None);
        }
        let mut b = header(LEGACY_VAULT);
        b.push(self.height());
        b.extend(self.seq.to_be_bytes());
        b.extend(self.packed());
        save(s, &k, Some(b))
    }
}
fn average(old: u128, n: u64, b: u128, q: u64) -> Result<u128, Fail> {
    let total = u128::from(n) + u128::from(q);
    let (lo, hi, weight) = if old <= b { (old, b, q) } else { (b, old, n) };
    let delta = chain_econ::arith::mul_div(hi - lo, u128::from(weight), total).ok_or_else(corrupt)?;
    Ok(lo + delta)
}
#[allow(clippy::too_many_arguments)]
pub(super) fn change(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    who: B32,
    parent: Item,
    child: Option<Item>,
    slot: u8,
    q: u64,
    deposit: bool,
) -> Result<(), Fail> {
    let t = cx.block.time_ms;
    let mut p = Position::custody(s, cx, parent, who)?;
    if deposit {
        p.check(cx, who, 1, Unit::LOCKS)?
    }
    let u = p.unit.as_mut().ok_or(Fail::field(0x341a, 3))?;
    let trial = chain_tx::actions::active(&cx.params.rules);
    // The court reads each stop's end, so stale stop flags never lock a unit.
    let flags = if trial { Unit::LOCKS & !96 } else { Unit::LOCKS };
    if deposit || !trial {
        require(u.status == Unit::HELD && u.holder == who && u.flags & flags == 0, 0x341a, 3)?;
    }
    let mut v = Vault::load_for(s, parent, u.vault_hash, trial)?;
    let mut e = if deposit {
        let child = child.ok_or_else(corrupt)?;
        if slot != 0 {
            require(!v.entries.iter().any(|e| e.slot == slot), 0x3482, 4)?;
            let family = SLOTS;
            // The existing composition writer uses the canonical 1745
            // declaration. Never fall back to an unrelated preview slot.
            let family = if chain_tx::actions::active(&cx.params.rules) { 0x1745 } else { family };
            accepts(s, &parent.work, slot, child, family)?;
        }
        let i = v.entries.iter().position(|e| e.child == child);
        require(i.is_some() || v.entries.len() < 32, 0x347d, 0)?;
        match i {
            Some(i) => v.entries.remove(i),
            None => Entry { child, q: 0, basis: 0, slot, height: 0, hash: ZERO32 },
        }
    } else {
        let i = v
            .entries
            .iter()
            .position(|e| child.map_or(e.slot == slot, |c| c == e.child) && e.q >= q)
            .ok_or(Fail::field(0x347f, if slot != 0 { 4 } else { 5 }))?;
        v.entries.remove(i)
    };
    let c = e.child;
    if chain_tx::actions::active(&cx.params.rules) {
        crate::handlers::beyond::court::vault_change(s, cx, parent, c, &who, q, t, deposit)?;
        if c.serial != 0 {
            set_parent(s, c, deposit.then_some(parent))?;
        }
    }
    let ck = keys::nft_class(&c.work, c.class);
    require(records::exists(s, &ck)?, 0x1002, 6)?;
    let mut class: NftClass = typed::get(s, &ck)?;
    let mut work: Work = typed::get(s, &keys::work(&c.work))?;
    if deposit {
        require(work.status == Work::OPEN, 0x3410, 5)?;
        require(work.birth_currency == cx.params.currency_asset, 0x3411, 5)?;
        require(work.mutability == 1, 0x347b, 5)?;
        let permitted = if trial {
            class_enabled(s, &c.work, c.class)?
        } else {
            get(s, &legacy_class_key(&c.work, c.class))? == Some(header(LEGACY_VAULTABLE))
        };
        require(permitted, 0x3480, 6)?;
        require(class.binding == binding::FREE && class.schedule_steps == 0, 0x348b, 6)?;
        require(matches!(class.numbering, 1 | 2), 0x341a, 7)?;
        require((class.numbering == numbering::NONE) == (c.serial == 0), 0x341a, 7)?;
    }
    let mut holder = nft::Holder::read(s, &c.work, c.class, &work, &who)?;
    let kind = if deposit { 58 } else { 59 };
    let n = (u64::from(e.order().0) << 56) + (u64::from(c.class) << 8) + u64::from(e.slot);
    let event = |root: &B32, b: &B32| nft::event_root(root, kind, t, cx.tx_id, &who, b, n, q.into());
    let unit = if c.serial != 0 {
        let child_pos = Position::custody(s, cx, c, who)?;
        if deposit {
            require(!child_pos.book.entries.iter().any(|g| child_pos.live(g, t)), 0x3477, 7)?
        }
        let mut x = child_pos.unit.ok_or(Fail::field(0x341a, 7))?;
        if deposit {
            let child_flags = if trial { x.flags & !96 } else { x.flags };
            require(x.status == Unit::HELD && child_flags == 0 && x.holder == who, 0x341a, 7)?;
            require(x.seed_state != 1, 0x345d, 7)?;
            e.hash = x.vault_hash;
            e.height = Vault::load_for(s, c, e.hash, trial)?.height();
            require(e.height < 2, 0x347e, 7)?;
            nft::leave(&mut x, t);
            x.status = VAULTED;
            x.holder = ZERO32;
            x.lock_ref = id(parent);
        } else {
            if x.status != VAULTED || x.lock_ref != id(parent) || x.vault_hash != e.hash {
                return Err(corrupt().into());
            }
            x.status = Unit::HELD;
            x.holder = who;
            x.lock_ref = ZERO32;
            x.acquired_ms = t;
            x.holder_count = x.holder_count.saturating_add(1);
            x.transfer_count = x.transfer_count.saturating_add(1);
            holder.acquire(1, t, x.basis)?;
        }
        if trial {
            court::refresh_hints(s, c, &mut x, t)?;
        }
        x.nonce = x.nonce.checked_add(1).ok_or(Fail::field(0x1008, 7))?;
        x.history_root = event(&x.history_root, &id(parent));
        u.history_root = event(&u.history_root, &id(c));
        Some(x)
    } else {
        if deposit {
            let h = &holder.holding;
            require(class.resale.base != chain_tx::nft_ops::resale_base::NEW_HIGH && h.lots.is_empty(), 0x010a, 6)?;
            let free = h
                .quantity
                .saturating_sub(h.locked)
                .saturating_sub(h.granted)
                .saturating_sub(h.primary_qty)
                .saturating_sub(h.unplaced_qty);
            require(free >= q, 0x3405, 8)?;
            e.basis = average(e.basis, e.q, h.avg_basis, q)?;
        } else {
            holder.acquire(q, t, e.basis)?
        }
        work.provenance_root = event(&work.provenance_root, &id(parent));
        u.history_root = event(&u.history_root, &c.work);
        None
    };
    if deposit {
        holder.dispose(q, t)?;
        class.excluded_qty = class.excluded_qty.checked_add(q).ok_or_else(corrupt)?;
        e.q = e.q.checked_add(q).ok_or_else(corrupt)?;
    } else {
        class.excluded_qty = class.excluded_qty.checked_sub(q).ok_or_else(corrupt)?;
        e.q -= q;
    }
    if e.q > 0 {
        v.entries.push(e)
    }
    v.entries.sort_by_key(Entry::order);
    holder.write_class(s, &c.work, c.class, &work, &class)?;
    typed::put(s, &ck, &class)?;
    if let Some(x) = unit {
        typed::put(s, &keys::unit(&c.work, c.class, c.serial), &x)?
    } else {
        typed::put(s, &keys::work(&c.work), &work)?
    }
    let uk = keys::unit(&parent.work, parent.class, parent.serial);
    if trial {
        typed::put(s, &uk, u)?;
        return update(s, parent, v, 0, t);
    }
    v.seq = v.seq.checked_add(1).ok_or(Fail::field(0x1008, 3))?;
    u.vault_hash = v.digest(parent);
    typed::put(s, &uk, u)?;
    v.save_legacy(s, parent)
}

// The existing Unit carries a parent id, not the parent's coordinates.
// Store the coordinates on deposit. Validate each hop
// against both the id and the parent's authenticated vault before use.
const PARENT: u16 = 0x1c01;

pub(in crate::handlers) fn set_parent(s: &mut dyn StateWrite, i: Item, parent: Option<Item>) -> Result<(), Fail> {
    let k = key(PARENT, &id(i));
    let value = parent.map(|p| {
        let mut b = header(PARENT);
        b.extend(p.work);
        b.push(p.class);
        b.extend(p.serial.to_be_bytes());
        b
    });
    save(s, &k, value)
}
pub(in crate::handlers) fn parent_of(s: &dyn StateView, i: Item, u: &Unit) -> Result<Item, Fail> {
    let b = get(s, &key(PARENT, &id(i)))?.ok_or(Fail::field(0x3848, 1))?;
    let mut cur = read(&b, PARENT).map_err(|_| corrupt())?;
    let parent = Item {
        work: cur.b32().map_err(|_| corrupt())?,
        class: cur.u8().map_err(|_| corrupt())?,
        serial: cur.u64().map_err(|_| corrupt())?,
    };
    cur.finish().map_err(|_| corrupt())?;
    let top: Unit = typed::get(s, &keys::unit(&parent.work, parent.class, parent.serial))?;
    let v = Vault::load_for(s, parent, top.vault_hash, true)?;
    if id(parent) != u.lock_ref || !v.entries.iter().any(|e| e.child == i && e.hash == u.vault_hash) {
        return Err(corrupt().into());
    }
    Ok(parent)
}

pub(in crate::handlers) fn contents(s: &dyn StateView, i: Item) -> Result<Vec<Item>, Fail> {
    let u: Unit = typed::get(s, &keys::unit(&i.work, i.class, i.serial))?;
    if u.vault_hash == ZERO32 {
        return Ok(vec![]);
    }
    Ok(Vault::load_for(s, i, u.vault_hash, true)?.entries.into_iter().map(|e| e.child).collect())
}

/// Update the changed vault and each enclosing child commitment. Both
/// ordinary exits and forced returns use this same bounded path.
pub(in crate::handlers) fn update(
    s: &mut dyn StateWrite,
    i: Item,
    mut v: Vault,
    depth: u8,
    now: u64,
) -> Result<(), Fail> {
    let key = keys::unit(&i.work, i.class, i.serial);
    let mut u: Unit = typed::get(s, &key)?;
    let parent = if u.status == VAULTED {
        if depth >= 2 {
            return Err(corrupt().into());
        }
        Some(parent_of(s, i, &u)?)
    } else {
        None
    };
    v.seq = v.seq.checked_add(1).ok_or(Fail::field(0x1008, 3))?;
    let height = v.height();
    court::refresh_hints(s, i, &mut u, now)?;
    u.vault_hash = v.digest(i);
    typed::put(s, &key, &u)?;
    anchors::store(s, i, v, now)?;
    if let Some(parent) = parent {
        let p: Unit = typed::get(s, &keys::unit(&parent.work, parent.class, parent.serial))?;
        let mut outer = Vault::load_for(s, parent, p.vault_hash, true)?;
        let e = outer.entries.iter_mut().find(|e| e.child == i).ok_or_else(corrupt)?;
        e.hash = u.vault_hash;
        e.height = height;
        update(s, parent, outer, depth + 1, now)?;
    }
    Ok(())
}
