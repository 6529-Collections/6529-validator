//! Wallet-held native NFT rights. Rehearsal keys are private to rule 19.
use super::{nft, Cx};
use crate::{
    error::{ExecError, Fail},
    signer::Signer,
    typed::{self, Holding, NftClass, Unit, Work},
};
use chain_state::{
    keys,
    records::{self, AccessError},
    state::{StateView, StateWrite},
};
use chain_tx::{
    hash::{address_word, B32, ZERO32},
    ids,
    nft_ops::{binding, numbering},
    nft_rights::*,
    schema::{Reader, Value},
};

mod approval;
pub(super) mod gate;
pub(super) mod release;
pub(super) use release::{binding_and_mask, effective_binding, release_enabled};
pub mod book;
pub mod identity;
pub(super) mod lien;
pub(crate) mod locks;
mod vote;
pub use approval::cancel_approval;
pub mod pot;
mod recipe;
pub mod vault;
fn declaration_read(cx: &Cx<'_>) -> Result<(), Fail> {
    if chain_tx::nft_rights::declarations_enabled(&cx.params.rules) {
        cx.meter.add(cx.params.prices().read())?;
    }
    Ok(())
}

pub(super) fn add_class(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    use chain_state::state::Overlay;
    use chain_tx::nft_ops as no;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    require(
        cx.header.principal != ZERO32
            && cx.header.key_id == address_word(address)
            && cx.header.key_type == 1
            && cx.header.auth_ref == ZERO32,
        0x1004,
        0,
    )?;
    let d = Declaration::parse(body, &cx.params.rules)?;
    let id = d.common.work_id;
    // Preserve atomicity across NF1 and every immutable side record.
    let mut pending = Overlay::new(&*s);
    let identity = cx.params.rules.private_identity_class() && !d.recipe && !d.vaultable && d.distribution.is_none();
    if identity {
        // NF1 checks the draft maker (and resets earlier acceptances), or ADD_CLASS on an open work.
        cx.meter.add(chain_tx::work::identity::class_extra(&cx.params.rules))?;
    } else if d.recipe && composition_profile(&cx.params.rules) {
        // NF1 authorizes the draft maker. Read the resulting Work and Class.
        declaration_read(cx)?;
        declaration_read(cx)?;
    } else {
        declaration_read(cx)?;
        checked_draft(&pending, cx, id, cx.header.principal, true)?;
    }
    nft::class_add(&mut pending, cx, &d.common)?;
    let after = typed::get::<Work, _>(&pending, &keys::work(&id))?;
    let ci = after.class_count;
    if identity {
        identity::create(&mut pending, &id, ci, d.no_grant)?;
    }
    if d.recipe {
        if composition_profile(&cx.params.rules) {
            require(after.status == Work::DRAFT, 0x3410, 1)?;
        }
        let k = keys::nft_class(&id, ci);
        let mut c: NftClass = typed::get(&pending, &k)?;
        c.supply_rule = no::supply::RECIPE;
        c.sale_handler = no::sale::RECIPE;
        typed::put(&mut pending, &k, &c)?;
    }
    if let Some(terms) = d.distribution {
        pot::declare(&mut pending, cx, id, ci, terms)?;
    }
    if d.vaultable {
        vault::declare_vaultable(&mut pending, cx, id, ci)?;
    }
    if d.set != ZERO32 || d.plain != ZERO32 {
        declare_world(&mut pending, cx, id, ci, d.set, d.term, d.seal_at, d.plain)?;
    }
    super::beyond::draft::legacy(&mut pending, cx, &id)?;
    for (k, v) in pending.into_diff() {
        save(s, &k, v)?;
    }
    Ok(())
}

pub(super) fn discard_free_classes(s: &mut dyn StateWrite, id: &B32, count: u8) -> Result<(), Fail> {
    for ci in 1..=count {
        // The draft cleanup has already checked and discarded ClassTerms.
        let k = pot::registered_key(id, ci);
        if get(s, &k)?.is_some() {
            save(s, &k, None)?;
        }
    }
    Ok(())
}

pub(super) fn discard_declarations(s: &mut dyn StateWrite, id: &B32, count: u8) -> Result<(), Fail> {
    let remove = |s: &mut dyn StateWrite, k: Vec<u8>| -> Result<(), Fail> {
        if records::exists(s, &k)? {
            save(s, &k, None)?;
        }
        Ok(())
    };
    for ci in 1..=count {
        remove(s, vault::legacy_class_key(id, ci))?;
        remove(s, world_key(id, ci))?;
    }
    remove(s, key(SLOTS, id))?;
    remove(s, key(CITATIONS, id))
}
const HOLD: u16 = 0xe120;
// NF4.2. The private E121 mock layout is separate; no implicit import.
const UNIT_RIGHTS: u16 = 0x1742;
const UNIT_BOOK: u16 = 0xe121;
const POOL_BOOK: u16 = 0xe122;
const GRANTED: u16 = 1 << 8;
const LOCKED: u16 = 1 << 9;
fn corrupt() -> ExecError {
    ExecError::Invariant("NFT rights index")
}
fn key(f: u16, id: &B32) -> Vec<u8> {
    [f.to_be_bytes().as_slice(), id].concat()
}
fn header(f: u16) -> Vec<u8> {
    [f.to_be_bytes(), 1u16.to_be_bytes()].concat()
}
fn read<'a>(b: &'a [u8], f: u16) -> Result<Reader<'a>, u16> {
    let mut r = Reader::new(b);
    if r.u16()? != f || r.u16()? != 1 {
        return Err(1);
    }
    Ok(r)
}
fn get(s: &dyn StateView, k: &[u8]) -> Result<Option<Vec<u8>>, Fail> {
    Ok(s.get(k).map_err(AccessError::State)?)
}
fn save(s: &mut dyn StateWrite, k: &[u8], v: Option<Vec<u8>>) -> Result<(), Fail> {
    match v {
        Some(b) => s.set(k, b),
        None => s.delete(k),
    }
    .map_err(AccessError::State)?;
    Ok(())
}

struct Hold {
    owner: B32,
    item: Item,
    quantity: u64,
    party: B32,
    votes: u8,
    reference: B32,
    until: u64,
    made: u64,
}
impl Hold {
    fn encode(&self) -> Vec<u8> {
        self.encode_kind(1)
    }
    fn encode_kind(&self, kind: u8) -> Vec<u8> {
        let mut b = header(HOLD);
        b.push(kind);
        b.extend(self.owner);
        b.extend(self.item.work);
        b.push(self.item.class);
        b.extend(self.item.serial.to_be_bytes());
        b.extend(self.quantity.to_be_bytes());
        b.extend(self.party);
        b.push(self.votes);
        b.extend(self.reference);
        b.extend(self.until.to_be_bytes());
        b.extend(self.made.to_be_bytes());
        b
    }
    fn decode(b: &[u8], kind: u8) -> Result<Self, u16> {
        let mut r = read(b, HOLD)?;
        if r.u8()? != kind {
            return Err(1);
        }
        let h = Self {
            owner: r.b32()?,
            item: Item { work: r.b32()?, class: r.u8()?, serial: r.u64()? },
            quantity: r.u64()?,
            party: r.b32()?,
            votes: r.u8()?,
            reference: r.b32()?,
            until: r.u64()?,
            made: r.u64()?,
        };
        r.finish()?;
        Ok(h)
    }
    fn load(s: &dyn StateView, id: &B32) -> Result<Self, Fail> {
        let b = get(s, &key(HOLD, id))?.ok_or(Fail::field(0x1002, 1))?;
        require(b.get(4) == Some(&1), 0x1002, 1)?;
        Ok(Self::decode(&b, 1).map_err(|_| corrupt())?)
    }
}
#[derive(Default)]
struct Book {
    held: u64,
    holds: u16,
    entries: Vec<Grant>,
}
impl Book {
    fn decode(b: &[u8], f: u16) -> Result<Self, u16> {
        let book = Self::read_list(b, f)?;
        if f == UNIT_RIGHTS
            && (book.held != 0 || book.entries.is_empty() || !book.entries.iter().all(valid_display_record))
        {
            return Err(1);
        }
        Ok(book)
    }
    fn read_list(b: &[u8], f: u16) -> Result<Self, u16> {
        let mut r = read(b, f)?;
        let (held, holds, n) =
            if f == UNIT_RIGHTS { (u64::from(r.u8()?), 0, r.u32()?) } else { (r.u64()?, r.u16()?, r.u32()?) };
        if n > 16 || holds > 16 {
            return Err(1);
        }
        let entries: Vec<Grant> = (0..n).map(|_| Grant::read(&mut r)).collect::<Result<_, _>>()?;
        r.finish()?;
        Ok(Self { held, holds, entries })
    }
    fn encode(&self, f: u16) -> Option<Vec<u8>> {
        if self.entries.is_empty() && self.holds == 0 {
            return None;
        }
        let mut b = header(f);
        if f == UNIT_RIGHTS {
            // The numbered count is bounded by the 16-entry list.
            b.push(self.held as u8);
        } else {
            b.extend(self.held.to_be_bytes());
            b.extend(self.holds.to_be_bytes());
        }
        b.extend((self.entries.len() as u32).to_be_bytes());
        for g in &self.entries {
            g.encode(&mut b)
        }
        Some(b)
    }
}
struct Position {
    item: Item,
    owner: B32,
    work: Work,
    class: NftClass,
    unit: Option<Unit>,
    balance: Holding,
    family: u16,
    index: Vec<u8>,
    book: Book,
}
fn registered_custody(cx: &Cx<'_>) -> bool {
    let r = &cx.params.rules;
    chain_tx::actions::active(r) && r.network_id == ids::NETWORK_ID_CHAIN_1
}
impl Position {
    fn load(s: &dyn StateView, item: Item, holder: B32) -> Result<Self, Fail> {
        Self::load_book(s, item, holder, UNIT_BOOK)
    }
    fn custody(s: &dyn StateView, cx: &Cx<'_>, item: Item, holder: B32) -> Result<Self, Fail> {
        if !registered_custody(cx) {
            return Self::load(s, item, holder);
        }
        // Vaults and liens use the same numbered rights as GRANT and END.
        // An ENDS grant has no flag on the unit itself.
        let class = Self::checked_class(s, item)?;
        require(item.serial != 0, 0x341a, 3)?;
        let work = typed::get(s, &keys::work(&item.work))?;
        book::load(s, item, holder, Some((work, class)), false)
    }
    fn rights(s: &dyn StateView, item: Item, holder: B32, r: &chain_tx::rules::Rules) -> Result<Self, Fail> {
        if !narrow_domain(&r.network_id) {
            return Self::load(s, item, holder);
        }
        require(display_profile(r) && item.serial != 0, chain_tx::codes::UNKNOWN_VERSION, 0)?;
        let p = Self::load_book(s, item, holder, UNIT_RIGHTS)?;
        let u = p.unit.as_ref().ok_or_else(corrupt)?;
        // ENDS never sets RIGHT_HELD, and epochs cannot come from a future holder.
        if u.flags & GRANTED != 0 || p.book.entries.iter().any(|g| g.epoch > u.holder_count) {
            return Err(corrupt().into());
        }
        Ok(p)
    }
    fn checked_class(s: &dyn StateView, item: Item) -> Result<NftClass, Fail> {
        let Item { work, class, serial } = item;
        let wk = keys::work(&work);
        let ck = keys::nft_class(&work, class);
        require(records::exists(s, &wk)?, 0x1002, 1)?;
        require(records::exists(s, &ck)?, 0x1002, 2)?;
        let c: NftClass = typed::get(s, &ck)?;
        require(matches!(c.numbering, 1 | 2), 0x341a, 3)?;
        require((c.numbering == numbering::NONE) == (serial == 0), 0x341a, 3)?;
        Ok(c)
    }
    fn load_book(s: &dyn StateView, item: Item, holder: B32, f: u16) -> Result<Self, Fail> {
        let Item { work, class, serial } = item;
        let c = Self::checked_class(s, item)?;
        let (family, unit, owner, index) = if serial == 0 {
            let mut k = key(POOL_BOOK, &work);
            k.push(class);
            k.extend(holder);
            (POOL_BOOK, None, holder, k)
        } else {
            let uk = keys::unit(&work, class, serial);
            require(records::exists(s, &uk)?, 0x1002, 3)?;
            let u: Unit = typed::get(s, &uk)?;
            let owner = u.holder;
            let mut k = key(f, &work);
            k.push(class);
            k.extend(serial.to_be_bytes());
            (f, Some(u), owner, k)
        };
        let balance =
            if serial == 0 { typed::get(s, &keys::holding(&work, class, &owner))? } else { Holding::default() };
        let book = match get(s, &index)? {
            None => Book::default(),
            Some(b) => Book::decode(&b, family).map_err(|_| corrupt())?,
        };
        Ok(Self { item, owner, work: typed::get(s, &keys::work(&work))?, class: c, unit, balance, family, index, book })
    }
    fn check(&self, cx: &Cx<'_>, actor: B32, q: u64, allowed: u16) -> Result<(), Fail> {
        require(self.work.status == Work::OPEN, 0x3410, 1)?;
        require(self.work.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
        if allowed != Unit::LOCKS {
            require(self.class.binding == binding::FREE && self.class.schedule_steps == 0, 0x348d, 2)?;
        }
        if let Some(u) = &self.unit {
            require(self.owner == actor, 0x1004, 3)?;
            require(u.status == Unit::HELD && u.flags & (Unit::UNPLACED | (Unit::LOCKS & !allowed)) == 0, 0x341a, 3)?;
            require(u.seed_state != 1, 0x345d, 3)?;
        } else {
            let h = &self.balance;
            let free = h.quantity.checked_sub(h.locked).and_then(|v| v.checked_sub(h.granted)).ok_or_else(corrupt)?;
            require(free >= q, 0x3405, 4)?;
        }
        Ok(())
    }
    fn live(&self, g: &Grant, t: u64) -> bool {
        t < g.end
            && self.unit.as_ref().is_none_or(|u| {
                u.status != Unit::BURNED && (g.mode == 3 || u.status == Unit::HELD && u.holder_count == g.epoch)
            })
    }
    fn event(&mut self, cx: &Cx<'_>, kind: u8, a: B32, b: B32, n: u64, v: u128) {
        let root = match &mut self.unit {
            Some(u) => &mut u.history_root,
            None => &mut self.work.provenance_root,
        };
        *root =
            nft::event_root(root, kind, cx.block.time_ms, cx.tx_id, &a, &b, nft::class_quantity(self.item.class, n), v)
    }
    fn store(mut self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let Item { work, class, serial } = self.item;
        if let Some(mut u) = self.unit {
            self.book.held = self.book.entries.iter().filter(|g| g.mode == 3).count() as u64;
            if self.family == UNIT_RIGHTS
                && (self.book.held != 0
                    || self.book.holds != 0
                    || self.book.entries.len() > 16
                    || !self.book.entries.iter().all(valid_display_record))
            {
                return Err(corrupt().into());
            }
            if self.book.held > 0 {
                u.flags |= GRANTED
            } else {
                u.flags &= !GRANTED
            }
            typed::put(s, &keys::unit(&work, class, serial), &u)?;
        } else {
            typed::put(s, &keys::holding(&work, class, &self.owner), &self.balance)?;
            typed::put(s, &keys::work(&work), &self.work)?;
        }
        save(s, &self.index, self.book.encode(self.family))
    }
}
fn licensed(w: &Work, t: u64, slot: u8) -> bool {
    let r = &w.rights;
    t >= r.from_ms && (r.to_ms == 0 || t < r.to_ms) && matches!((r.grants >> (slot * 2)) & 3, 1 | 2)
}
use chain_tx::hash::{keccak256_parts, Abi};
const WORLD: u16 = 0xe126;
const AUDIT: u16 = 0xe127;
fn world_key(work: &B32, class: u8) -> Vec<u8> {
    world_at(WORLD, work, class)
}
fn world_at(family: u16, work: &B32, class: u8) -> Vec<u8> {
    let mut k = key(family, work);
    k.push(class);
    k
}
/// Write the immutable world record as part of an atomic class declaration.
#[allow(clippy::too_many_arguments)]
pub fn declare_world(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    work: B32,
    class: u8,
    set: B32,
    term: u64,
    seal_at: u64,
    plain: B32,
) -> Result<(), Fail> {
    let joint = cx.params.rules.joint_19();
    let world = if joint { 0x1768 } else { WORLD };
    if joint {
        // The preceding class_add authenticated the maker or ADD_CLASS controller.
        require(
            (set == ZERO32 || cx.params.runs(CUSTODY, 1)) && (plain == ZERO32 || cx.params.runs(OPEN, 1)),
            0x0106,
            0,
        )?;
        cx.meter.add(1000)?;
    } else {
        require(enabled(&cx.params.rules), 0x0106, 0)?;
        checked_draft(s, cx, work, cx.header.principal, true)?;
        require(records::exists(s, &keys::nft_class(&work, class))?, 0x1002, 2)?;
    }
    declaration_read(cx)?;
    let k = world_at(world, &work, class);
    require(get(s, &k)?.is_none(), 0x1003, 2)?;
    if set != ZERO32 {
        declaration_read(cx)?;
        let members = get(s, &key(if joint { 0x1767 } else { ATTESTORS }, &set))?.ok_or(Fail::field(0x1002, 28))?;
        if chain_tx::nft_rights::declarations_enabled(&cx.params.rules) {
            require(members.get(4) == Some(&1), 0x1002, 28)?;
        }
        require((86400000..=if joint { cx.params.custody_max_ms } else { 34560000000 }).contains(&term), 0x0109, 29)?;
    } else {
        require(term == 0, 0x010d, 29)?
    }
    require(plain != ZERO32 || seal_at == 0, 0x010d, 32)?;
    let mut b = header(world);
    b.push((set != ZERO32) as u8);
    b.extend(set);
    b.extend(term.to_be_bytes());
    b.push((plain != ZERO32) as u8);
    b.extend(ZERO32);
    b.extend(seal_at.to_be_bytes());
    b.extend(ZERO32);
    b.extend(plain);
    b.extend(0u64.to_be_bytes());
    b.extend(ZERO32);
    save(s, &k, Some(b))
}
fn statement_digest(cx: &Cx<'_>, set: &B32, a: &Statement) -> B32 {
    use super::market::{class_id, unit_id};
    let Item { work, class, serial } = a.item;
    let id = if serial == 0 { class_id(&work, class) } else { unit_id(&work, class, serial) };
    let payload = Abi::tagged("6529.NftCustody.v1")
        .bytes32(&work)
        .uint(class.into())
        .uint(serial.into())
        .uint(a.audit.into())
        .uint(a.until.into())
        .bytes32(&a.hash)
        .uint(a.count.into())
        .hash();
    let message =
        Abi::tagged("NftSetAct(bytes32 setId,uint8 act,bytes32 subject,bytes32 payloadHash,uint64 validUntilMs)")
            .bytes32(set)
            .uint(1)
            .bytes32(&id)
            .bytes32(&payload)
            .uint(a.expiry.into())
            .hash();
    keccak256_parts(&[&[0x19, 1], &chain_tx::envelope::domain_separator(&cx.params.network_id), &message])
}
fn quorum(s: &dyn StateView, cx: &Cx<'_>, set: B32, a: &Statement) -> Result<(), Fail> {
    use crate::typed::{AddressBinding, Principal};
    let joint = cx.params.rules.joint_19();
    let family = if joint { 0x1767 } else { ATTESTORS };
    let b = get(s, &key(family, &set))?.ok_or_else(corrupt)?;
    if joint && !b.starts_with(&header(family)) {
        return Err(corrupt().into());
    }
    if b.len() < 54 || b[4] != 1 {
        return Err(corrupt().into());
    }
    let count = u32::from_be_bytes(b[46..50].try_into().map_err(|_| corrupt())?) as usize;
    if !(1..=32).contains(&count) || (joint && (b[5] == 0 || usize::from(b[5]) > count)) || b.len() != 54 + 32 * count {
        return Err(corrupt().into());
    }
    let tail = 50 + count * 32;
    let size = u32::from_be_bytes(b[tail..tail + 4].try_into().map_err(|_| corrupt())?) as usize;
    if joint && size != 0 {
        return Err(corrupt().into());
    }
    let mut own = vec![];
    let mut members = vec![];
    let aliases = crate::heirs::aliases(s, cx.params, &cx.header.principal)?;
    for word in b[50..tail].chunks_exact(32) {
        let m: B32 = word.try_into().map_err(|_| corrupt())?;
        own.push(m == cx.header.principal || aliases.contains(&m));
        members.push(m)
    }
    if joint {
        if members.contains(&ZERO32) || members.windows(2).any(|w| w[0] >= w[1]) {
            return Err(corrupt().into());
        }
        for (i, (idx, _)) in a.approvals.iter().enumerate() {
            if own.get(*idx as usize) != Some(&false) {
                return Err(Fail::Rule(chain_tx::codes::Reject::field(chain_tx::codes::SET_APPROVAL, 9, i as u32 + 1)));
            }
        }
    }
    let digest = statement_digest(cx, &set, a);
    for (i, (idx, sig)) in a.approvals.iter().enumerate() {
        let bad = || Fail::Rule(chain_tx::codes::Reject::field(0x34b8, 9, i as u32 + 1));
        let j = *idx as usize;
        if j >= count || own[j] {
            return Err(bad());
        }
        let addr = chain_tx::sig::recover_secp256k1(&digest, sig).map_err(|_| bad())?;
        let binding: AddressBinding = typed::get(s, &keys::address_binding(&addr))?;
        if binding.principal_id != members[j] {
            return Err(bad());
        }
        let p: Principal = typed::get(s, &keys::principal(&members[j]))?;
        if p.kind != Principal::PERSON
            || p.status != Principal::ACTIVE
            || records::exists(s, &keys::account_policy(&members[j]))?
        {
            return Err(bad());
        }
    }
    require(cx.block.time_ms < a.expiry, 0x100e, 8)?;
    require(a.approvals.len() + usize::from(own.contains(&true)) >= b[5] as usize, 0x34b8, 9)?;
    Ok(())
}
fn open_work(s: &dyn StateView, cx: &Cx<'_>, id: &B32) -> Result<Work, Fail> {
    let k = keys::work(id);
    require(records::exists(s, &k)?, 0x1002, 1)?;
    let w: Work = typed::get(s, &k)?;
    require(w.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
    require(w.status == Work::OPEN, 0x3410, 1)?;
    Ok(w)
}
const ATTESTORS: u16 = 0xe123;
const SLOTS: u16 = 0xe124;
const CITATIONS: u16 = 0xe125;
fn draft(s: &dyn StateView, cx: &Cx<'_>, id: B32, who: B32) -> Result<Work, Fail> {
    checked_draft(s, cx, id, who, false)
}
fn checked_draft(s: &dyn StateView, cx: &Cx<'_>, id: B32, who: B32, declaration: bool) -> Result<Work, Fail> {
    let w = maker_draft(s, cx, id, who, declaration)?;
    require(w.accepted == 0 && w.creators == [w.maker], 0x348e, 1)?;
    Ok(w)
}

fn maker_draft(s: &dyn StateView, cx: &Cx<'_>, id: B32, who: B32, declaration: bool) -> Result<Work, Fail> {
    let k = keys::work(&id);
    require(records::exists(s, &k)?, 0x1002, 1)?;
    let w: Work = typed::get(s, &k)?;
    require(w.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
    require(w.status == Work::DRAFT, 0x3410, 1)?;
    require(cx.block.time_ms < w.expires_ms, 0x3424, 1)?;
    if declaration && cx.params.heirs && who != ZERO32 && w.maker != ZERO32 && who != w.maker {
        declaration_read(cx)?;
    }
    require(crate::heirs::acts_for(s, cx.params, &who, &w.maker)?, 0x1004, 1)?;
    Ok(w)
}

/// Only a draft that already requires the extended creator signature
/// may change slots or citations after a creator signed. The caller
/// writes this revision only after all referenced works have checked.
fn composition_draft(s: &dyn StateView, cx: &Cx<'_>, id: B32, who: B32) -> Result<Work, Fail> {
    if composition_profile(&cx.params.rules) && chain_tx::actions::active(cx.params) {
        let mut w = maker_draft(s, cx, id, who, false)?;
        cx.meter.add(2_000)?;
        if super::beyond::draft::extended(s, &id)? {
            w.accepted = 0;
        } else {
            require(w.accepted == 0 && w.creators == [w.maker], 0x348e, 1)?;
        }
        return Ok(w);
    }
    draft(s, cx, id, who)
}

fn indexed(ok: bool, err: u16, i: usize) -> Result<(), Fail> {
    if !ok {
        return Err(Fail::Rule(chain_tx::codes::Reject::field(err, 2, i as u32 + 1)));
    }
    Ok(())
}
pub(super) fn discard_composition(s: &mut dyn StateWrite, id: &B32) -> Result<(), Fail> {
    for family in [0x1745, 0x1747] {
        let k = key(family, id);
        if records::exists(s, &k)? {
            save(s, &k, None)?;
        }
    }
    Ok(())
}
#[cfg(test)]
fn compose_info(s: &dyn StateView, id: &B32) -> Result<(u16, u8), Fail> {
    composition_info(s, id, SLOTS)
}
fn composition_info(s: &dyn StateView, id: &B32, family: u16) -> Result<(u16, u8), Fail> {
    let Some(data) = get(s, &key(family, id))? else { return Ok((0, 0)) };
    let mut r = read(&data, family).map_err(|_| corrupt())?;
    Ok((r.u16().map_err(|_| corrupt())?, r.u8().map_err(|_| corrupt())?))
}
fn actor(cx: &Cx<'_>) -> Result<B32, Fail> {
    match cx.signer {
        Signer::PreIdentity { address } if address_word(address) == cx.header.key_id => Ok(cx.header.key_id),
        _ => Err(Fail::field(0x1004, 0)),
    }
}
fn counterparty(s: &dyn StateView, who: B32, to: B32, f: u32) -> Result<(), Fail> {
    require(nft::proven(s, &to)?, 0x3403, f)?;
    require(to != who, 0x3408, f)?;
    Ok(())
}
pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    if code == chain_tx::actions::CLAIM && chain_tx::actions::active(cx.params) {
        return lien::settlement::claim(s, cx, body);
    }
    if cx.params.private_set() && code == chain_tx::nft_rights::SET {
        return attestor::run(s, cx, body);
    }
    check(code, body, cx.header, &cx.params.rules)?;
    if lock_profile(&cx.params.rules, code) {
        return locks::run(s, cx, code, body);
    }
    if book_profile(&cx.params.rules) && matches!(code, GRANT | END) {
        return book::run(s, cx, code, body);
    }
    let paired = matches!(code, RUN | COMPOSE | DECLARE | CITE) && composition_profile(&cx.params.rules);
    let slots_key = if paired { 0x1745 } else { SLOTS };
    let cites_key = if paired { 0x1747 } else { CITATIONS };
    let who = if paired {
        let Signer::Wallet { address } = cx.signer else {
            return Err(Fail::field(0x1004, 0));
        };
        require(address_word(address) == cx.header.key_id, 0x1004, 0)?;
        if code == RUN {
            cx.header.key_id
        } else {
            cx.header.principal
        }
    } else if identity(code) {
        match cx.signer {
            Signer::Wallet { address } | Signer::Member { address } if address_word(address) == cx.header.key_id => {
                cx.header.principal
            }
            _ => return Err(Fail::field(0x1004, 0)),
        }
    } else {
        actor(cx)?
    };
    let t = cx.block.time_ms;
    let action = parse(code, body)?;
    if display_domain(&cx.params.rules.network_id) && matches!(code, GRANT | END) {
        display_check(&action, &cx.params.rules)?;
    }
    match action {
        Action::Loan(id, op) => lien::run(s, cx, id, op),
        Action::Claim(claims) => pot::claim(s, cx, &claims),
        Action::Distribute(work, class, asset, amount, min, max) => {
            pot::distribute(s, cx, work, class, asset, amount, min, max)
        }
        Action::ApprovalOpen(id, class, terms) => approval::open(s, cx, id, class, terms),
        Action::ApprovalSign(id, mode, bits, hash) => approval::sign(s, cx, id, mode, bits, hash),
        Action::Declare(work, recipe) => recipe::declare(s, cx, who, work, recipe),
        Action::Run(work, index, serials) => recipe::run(s, cx, who, work, index, serials),
        Action::Vault { parent, child, slot, quantity, deposit } => {
            vault::change(s, cx, who, parent, child, slot, quantity, deposit)
        }
        Action::Open(id, class, opening, salt) => {
            let mut w = open_work(s, cx, &id)?;
            let family = if cx.params.joint_19() { 0x1768 } else { WORLD };
            let k = world_at(family, &id, class);
            let mut world = get(s, &k)?.ok_or(Fail::field(0x34bb, 2))?;
            if world.len() != 190 || !world.starts_with(&header(family)) {
                return Err(corrupt().into());
            }
            require(world[45] == 1 && world[150..158] == [0; 8], 0x34bb, 2)?;
            let at = u64::from_be_bytes(world[78..86].try_into().map_err(|_| corrupt())?);
            require(t >= at, 0x34be, 2)?;
            let digest =
                Abi::tagged("6529.NftSeal.v1").bytes32(&id).uint(class.into()).bytes32(&opening).bytes32(&salt).hash();
            require(world[118..150] == digest, 0x34bf, 3)?;
            world[150..158].copy_from_slice(&t.to_be_bytes());
            world[158..].copy_from_slice(&opening);
            w.provenance_root =
                nft::event_root(&w.provenance_root, 55, t, cx.tx_id, &who, &opening, nft::class_quantity(class, 0), 0);
            typed::put(s, &keys::work(&id), &w)?;
            save(s, &k, Some(world))
        }
        Action::Custody(a) => {
            let joint = cx.params.joint_19();
            let family = if joint { 0x1768 } else { WORLD };
            let audit = if joint { 0x1769 } else { AUDIT };
            if joint {
                cx.meter.add(chain_tx::work::approval_work(&cx.params.rules) * a.approvals.len() as u64)?;
            }
            let Item { work, class, serial } = a.item;
            let mut w = open_work(s, cx, &work)?;
            let ck = keys::nft_class(&work, class);
            let c: NftClass = typed::from_value(&get(s, &ck)?.ok_or(Fail::field(0x1002, 2))?)?;
            let world = get(s, &world_at(family, &work, class))?.ok_or(Fail::field(0x34ba, 2))?;
            if world.len() != 190 || !world.starts_with(&header(family)) {
                return Err(corrupt().into());
            }
            require(world[4] == 1, 0x34ba, 2)?;
            require((serial == 0) == (c.numbering == numbering::NONE), 0x341a, 3)?;
            let mut unit = if serial == 0 {
                None
            } else {
                let k = keys::unit(&work, class, serial);
                let u: Unit = typed::from_value(&get(s, &k)?.ok_or(Fail::field(0x1002, 3))?)?;
                require(u.status != Unit::BURNED, 0x341a, 3)?;
                Some(u)
            };
            let term = u64::from_be_bytes(world[37..45].try_into().map_err(|_| corrupt())?);
            require(a.audit <= t && t < a.until && a.until - a.audit <= term, 0x34bc, 5)?;
            let mut k = key(audit, &work);
            k.push(class);
            k.extend(serial.to_be_bytes());
            let prev = match get(s, &k)? {
                None => 0,
                Some(b) => {
                    if b.len() != 92 || !b.starts_with(&header(audit)) {
                        return Err(corrupt().into());
                    }
                    u64::from_be_bytes(b[52..60].try_into().map_err(|_| corrupt())?)
                }
            };
            require(prev.checked_add(1) == Some(a.count), 0x1001, 7)?;
            quorum(s, cx, world[5..37].try_into().map_err(|_| corrupt())?, &a)?;
            let mut b = header(audit);
            b.extend(a.audit.to_be_bytes());
            b.extend(a.until.to_be_bytes());
            b.extend(a.hash);
            b.extend(a.count.to_be_bytes());
            b.extend(who);
            let root = match &mut unit {
                Some(u) => &mut u.history_root,
                None => &mut w.provenance_root,
            };
            *root =
                nft::event_root(root, 54, t, cx.tx_id, &who, &a.hash, nft::class_quantity(class, 0), a.until.into());
            if let Some(u) = unit {
                typed::put(s, &keys::unit(&work, class, serial), &u)?
            } else {
                typed::put(s, &keys::work(&work), &w)?
            }
            save(s, &k, Some(b))
        }
        Action::Set(threshold, members) => {
            use crate::typed::Principal;
            let k = key(ATTESTORS, &ids::object_id(cx.tx_id, 0, 0x1767));
            require(get(s, &k)?.is_none(), 0x1003, 0)?;
            let mut b = header(ATTESTORS);
            b.extend([1, threshold]);
            b.extend(who);
            b.extend(t.to_be_bytes());
            b.extend((members.len() as u32).to_be_bytes());
            let mut possible = 0;
            for (i, m) in members.iter().enumerate() {
                let pk = keys::principal(m);
                indexed(records::exists(s, &pk)?, 0x100f, i)?;
                let p: Principal = typed::get(s, &pk)?;
                indexed(
                    matches!(p.status, Principal::ACTIVE | Principal::HELD)
                        && matches!(p.kind, Principal::PERSON | Principal::SHARED),
                    0x100f,
                    i,
                )?;
                if p.status == Principal::ACTIVE
                    && (*m == who || p.kind == Principal::PERSON && !records::exists(s, &keys::account_policy(m))?)
                {
                    possible += 1
                }
                b.extend(m);
            }
            require(threshold <= possible, 0x34b9, 1)?;
            b.extend(0u32.to_be_bytes());
            save(s, &k, Some(b))
        }
        Action::Compose(id, slots, bps) => {
            let mut w = composition_draft(s, cx, id, who)?;
            recipe::composition_allowed(s, cx, &id)?;
            let mut b = header(slots_key);
            b.extend(bps.to_be_bytes());
            b.push(composition_info(s, &id, slots_key)?.1);
            b.extend((slots.len() as u32).to_be_bytes());
            for (i, (slot, refs)) in slots.iter().enumerate() {
                b.push(*slot);
                b.extend((refs.len() as u32).to_be_bytes());
                for (work, class) in refs {
                    if paired {
                        cx.meter.add(2_000 + 2 * cx.params.prices().read())?;
                    }
                    indexed(records::exists(s, &keys::nft_class(work, *class))?, 0x1002, i)?;
                    if work != &id {
                        let parent: Work = typed::get(s, &keys::work(work))?;
                        indexed(parent.status == Work::OPEN, 0x3410, i)?;
                        indexed(!paired || parent.birth_currency == cx.params.currency_asset, 0x3411, i)?;
                    }
                    b.extend(work);
                    b.push(*class);
                }
            }
            w.provenance_root =
                nft::event_root(&w.provenance_root, 61, t, cx.tx_id, &who, &ZERO32, slots.len() as u64, bps.into());
            typed::put(s, &keys::work(&id), &w)?;
            save(s, &key(slots_key, &id), Some(b))
        }
        Action::Cite(id, cites) => {
            let mut w = composition_draft(s, cx, id, who)?;
            let mut b = header(cites_key);
            b.extend((cites.len() as u32).to_be_bytes());
            for (i, (rel, parent)) in cites.into_iter().enumerate() {
                if paired {
                    cx.meter.add(3_500 + 3 * cx.params.prices().read())?;
                }
                let pk = keys::work(&parent);
                indexed(records::exists(s, &pk)?, 0x1002, i)?;
                let src: Work = typed::get(s, &pk)?;
                indexed(src.status == Work::OPEN, 0x3410, i)?;
                indexed(src.birth_currency == cx.params.currency_asset, 0x3411, i)?;
                if rel != 2 {
                    let usage = if rel == 3 { 7 } else { 4 };
                    let mut ok = licensed(&src, t, usage);
                    if !ok && licensed(&src, t, usage + 8) {
                        let owned: crate::typed::Owned = typed::get(s, &keys::owned(1, &parent, &cx.header.key_id))?;
                        ok = owned.quantity > 0;
                    }
                    if paired && !ok {
                        ok = src.creators.contains(&who);
                        if !ok && cx.params.heirs {
                            cx.meter.add(cx.params.prices().read())?;
                            ok = crate::heirs::merged_from(s, &who)?.iter().any(|c| src.creators.contains(c));
                        }
                    }
                    for c in &src.creators {
                        if paired {
                            break;
                        }
                        if ok {
                            break;
                        }
                        ok = crate::heirs::acts_for(s, cx.params, &who, c)?;
                    }
                    indexed(ok, 0x3486, i)?;
                    indexed(composition_info(s, &parent, slots_key)?.0 == 0, 0x3487, i)?;
                }
                b.push(rel);
                b.extend(parent);
                w.provenance_root = nft::event_root(&w.provenance_root, 62, t, cx.tx_id, &who, &parent, rel.into(), 0);
            }
            typed::put(s, &keys::work(&id), &w)?;
            save(s, &key(cites_key, &id), Some(b))
        }
        Action::Lock { item, quantity, locker, until, votes, reference } => {
            require(until > t && until - t <= 126230400000, 0x3478, 7)?;
            if locker != ZERO32 {
                counterparty(s, who, locker, 6)?
            }
            let mut p = Position::load(s, item, who)?;
            p.check(cx, who, quantity, 0)?;
            let id = ids::object_id(cx.tx_id, 0, 0x1740);
            let k = key(HOLD, &id);
            require(get(s, &k)?.is_none(), 0x1003, 0)?;
            if votes == 1 {
                require(!p.book.entries.iter().any(|g| g.right == 4 && p.live(g, t)), 0x3476, 8)?
            }
            if let Some(u) = &mut p.unit {
                u.flags |= LOCKED;
                u.lock_ref = id;
            } else {
                require(p.book.holds < 16, 0x3474, 4)?;
                p.book.holds += 1;
                p.book.held = p.book.held.checked_add(quantity).ok_or_else(corrupt)?;
                p.balance.locked += quantity;
            }
            p.event(cx, 50, who, locker, quantity, until.into());
            p.store(s)?;
            let h = Hold { owner: who, item, quantity, party: locker, votes, reference, until, made: t };
            save(s, &k, Some(h.encode()))
        }
        Action::Unlock(id) => {
            let h = Hold::load(s, &id)?;
            if who != h.party {
                require(who == h.owner, 0x1004, 1)?;
                require(t >= h.until, 0x3475, 1)?;
            }
            let mut p = Position::load(s, h.item, h.owner)?;
            if let Some(u) = &mut p.unit {
                if u.holder != h.owner || u.lock_ref != id || u.flags & LOCKED == 0 {
                    return Err(corrupt().into());
                }
                u.flags &= !LOCKED;
                u.lock_ref = ZERO32;
            } else {
                p.book.holds = p.book.holds.checked_sub(1).ok_or_else(corrupt)?;
                p.book.held = p.book.held.checked_sub(h.quantity).ok_or_else(corrupt)?;
                p.balance.locked = p.balance.locked.checked_sub(h.quantity).ok_or_else(corrupt)?;
            }
            p.event(cx, 51, who, id, h.quantity, 0);
            p.store(s)?;
            save(s, &key(HOLD, &id), None)
        }
        Action::Grant(item, mut g) => {
            let rules = &cx.params.rules;
            let ordinary = narrow_domain(&rules.network_id);
            require(!ordinary || rules.joint_version() == 19, chain_tx::codes::UNKNOWN_VERSION, 0)?;
            let duration = if ordinary { rules.max_grant_ms } else { 157680000000 };
            require(g.end > t && g.end - t <= duration, 0x3478, 9)?;
            counterparty(s, who, g.grantee, 8)?;
            let mut p = Position::rights(s, item, who, rules)?;
            if display_domain(&cx.params.rules.network_id) {
                // A grant must not appropriate older, different rights by reusing a stale slot.
                require(t != 0 && p.unit.as_ref().is_some_and(|u| u.holder_count != 0), 0x341a, 3)?;
                require(p.book.entries.iter().all(valid_display_record), 0x3471, 5)?;
            }
            // Current NF1 classes have no noGrant field. Check the holder slot in the work license.
            if g.right == 3 {
                require(licensed(&p.work, t, 8 + g.usage), 0x3470, 6)?;
            }
            p.check(cx, who, g.quantity, if g.mode == 3 { GRANTED } else { Unit::LOCKS })?;
            if let Some(u) = &p.unit {
                require(
                    !p.book.entries.iter().any(|e| e.right == g.right && e.usage == g.usage && p.live(e, t)),
                    0x3471,
                    5,
                )?;
                if g.right == 4 && u.flags & LOCKED != 0 {
                    require(Hold::load(s, &u.lock_ref)?.votes == 0, 0x3476, 5)?
                }
                require(g.mode == 3 || u.holder_count != u32::MAX, 0x341a, 3)?;
                g.epoch = u.holder_count;
                if let Some(i) = p.book.entries.iter().position(|e| !p.live(e, t)) {
                    if ordinary {
                        cx.meter.add(chain_tx::nft_rights::display_replacement_work())?;
                    }
                    let old = p.book.entries.remove(i);
                    p.event(cx, 49, who, old.grantee, old.quantity, old.right.into());
                }
            } else {
                p.balance.granted += g.quantity
            }
            let max = if ordinary { usize::from(rules.max_grants_per_unit).min(16) } else { 8 };
            require(p.book.entries.len() < max, 0x3472, 0)?;
            g.from = t;
            p.book.entries.push(g);
            p.event(cx, 48, who, g.grantee, g.quantity, u128::from(g.right) * 256 + u128::from(g.mode));
            p.store(s)
        }
        Action::End(item, owner, g) => {
            let mut p = Position::rights(s, item, owner, &cx.params.rules)?;
            let i = p.book.entries.iter().position(|e| *e == g).ok_or(Fail::field(0x1002, 5))?;
            if who != g.grantee && (p.family == UNIT_RIGHTS || p.unit.as_ref().is_none_or(|u| u.status != Unit::BURNED))
            {
                require(who == p.owner, 0x1004, 5)?;
                require(g.may_end == 1 || !p.live(&g, t), 0x3473, 5)?;
            }
            p.book.entries.remove(i);
            if p.unit.is_none() {
                p.balance.granted = p.balance.granted.checked_sub(g.quantity).ok_or_else(corrupt)?
            }
            p.event(cx, 49, who, g.grantee, g.quantity, g.right.into());
            p.store(s)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        handlers::testkit::{self as t, code_of, ADDR, BLOCK, TX_ID},
        params::Params,
    };
    use chain_state::State;
    use chain_tx::{
        header::TxHeader,
        rules::Rules,
        schema::Value::{Struct as v, Uint as n},
    };
    const W: B32 = [1; 32];
    const B: [u8; 20] = [2; 20];
    const T: u64 = BLOCK.time_ms;
    fn b(a: B32) -> Value {
        Value::b32(&a)
    }
    fn params() -> Params {
        let rules = Rules::rule19_preview(ZERO32);
        Params::new(rules)
    }
    fn state(serial: u64) -> State {
        let mut s = t::state();
        typed::put(
            &mut s,
            &keys::work(&W),
            &Work { status: Work::OPEN, birth_currency: params().currency_asset, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::nft_class(&W, 1),
            &NftClass { numbering: if serial == 0 { 1 } else { 2 }, binding: 1, ..Default::default() },
        )
        .unwrap();
        let holder = address_word(&ADDR);
        typed::put(&mut s, &keys::holding(&W, 1, &holder), &Holding { quantity: 5, ..Default::default() }).unwrap();
        if serial != 0 {
            typed::put(
                &mut s,
                &keys::unit(&W, 1, serial),
                &Unit { holder, status: Unit::HELD, holder_count: 1, ..Default::default() },
            )
            .unwrap()
        }
        records::write(&mut s, &keys::receivable(&B), vec![]).unwrap();
        s
    }
    fn go(s: &mut State, a: [u8; 20], time_ms: u64, code: u16, body: &Value) -> Result<(), Fail> {
        let h = TxHeader { key_id: address_word(&a), rule_version: 19, key_type: 1, ..Default::default() };
        let block = crate::params::Block { time_ms, ..BLOCK };
        run(s, &Cx { block: &block, ..t::cx(&h, &Signer::PreIdentity { address: a }, &params()) }, code, body)
    }
    fn lock(serial: u128, q: u128) -> Value {
        v(vec![b(W), n(1), n(serial), n(q), n(2), b(address_word(&B)), n((T + 1).into()), n(0), b(ZERO32)])
    }
    fn unlock() -> Value {
        v(vec![b(ids::object_id(&TX_ID, 0, 0x1740))])
    }
    fn grant(serial: u128, q: u128) -> Value {
        v(vec![b(W), n(1), n(serial), n(q), n(1), n(0), n(2), b(address_word(&B)), n((T + 1).into()), n(3), n(0)])
    }
    fn end(serial: u128, q: u128) -> Value {
        v(vec![
            b(W),
            n(1),
            n(serial),
            b(if serial == 0 { address_word(&ADDR) } else { ZERO32 }),
            v(vec![n(1), n(0), n(3), n(0), b(address_word(&B)), n(T.into()), n((T + 1).into()), n(serial), n(q)]),
        ])
    }
    #[test]
    fn pooled_reservations_and_release_boundaries() {
        let mut s = state(0);
        go(&mut s, ADDR, T, LOCK, &lock(0, 3)).unwrap();
        assert_eq!(code_of(go(&mut s, ADDR, T, GRANT, &grant(0, 3))), 0x3405);
        go(&mut s, ADDR, T, GRANT, &grant(0, 2)).unwrap();
        assert_eq!(code_of(go(&mut s, ADDR, T, END, &end(0, 2))), 0x3473);
        assert_eq!(code_of(go(&mut s, B, T, END, &end(0, 1))), 0x1002);
        assert_eq!(code_of(go(&mut s, ADDR, T, UNLOCK, &unlock())), 0x3475);
        assert_eq!(code_of(go(&mut s, [3; 20], T + 1, UNLOCK, &unlock())), 0x1004);
        go(&mut s, ADDR, T + 1, UNLOCK, &unlock()).unwrap();
        go(&mut s, ADDR, T + 1, END, &end(0, 2)).unwrap();
        let h: Holding = typed::get(&s, &keys::holding(&W, 1, &address_word(&ADDR))).unwrap();
        assert_eq!((h.quantity, h.granted, h.locked), (5, 0, 0));
        assert_eq!(code_of(go(&mut s, B, T + 1, UNLOCK, &unlock())), 0x1002);
    }
    #[test]
    fn unit_exclusivity_and_early_party_release() {
        let mut s = state(1);
        let flags = |s: &State| typed::get::<Unit, _>(s, &keys::unit(&W, 1, 1)).unwrap().flags;
        go(&mut s, ADDR, T, GRANT, &grant(1, 1)).unwrap();
        assert_eq!(flags(&s), GRANTED);
        assert_eq!(code_of(go(&mut s, ADDR, T, GRANT, &grant(1, 1))), 0x3471);
        assert_eq!(code_of(go(&mut s, ADDR, T, LOCK, &lock(1, 1))), 0x341a);
        go(&mut s, B, T, END, &end(1, 1)).unwrap();
        go(&mut s, ADDR, T, LOCK, &lock(1, 1)).unwrap();
        assert_eq!(flags(&s), LOCKED);
        go(&mut s, B, T, UNLOCK, &unlock()).unwrap();
        assert_eq!(flags(&s), 0);
    }
    #[test]
    fn attestor_shape_and_draft_rights() {
        let mut s = state(1);
        let h = t::wallet_header();
        let h = TxHeader { rule_version: 19, ..h };
        let params = params();
        let signer = t::wallet();
        let cx = t::cx(&h, &signer, &params);
        let list = Value::List;
        let set = v(vec![n(1), list(vec![b(t::P)]), Value::Bytes(vec![])]);
        run(&mut s, &cx, SET, &set).unwrap();
        assert_eq!(code_of(run(&mut s, &cx, SET, &set)), 0x1003);
        let mut s = state(1);
        let bad = v(vec![n(1), list(vec![b([1; 32])]), Value::Bytes(vec![])]);
        assert_eq!(code_of(run(&mut s, &cx, SET, &bad)), 0x100f);
        let draft = [23; 32];
        let mut w = Work {
            status: Work::DRAFT,
            maker: t::P,
            creators: vec![t::P],
            birth_currency: params.currency_asset,
            expires_ms: T + 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&draft), &w).unwrap();
        let compose = v(vec![b(draft), list(vec![v(vec![n(2), list(vec![v(vec![b(W), n(1)])])])]), n(10)]);
        run(&mut s, &cx, COMPOSE, &compose).unwrap();
        assert_eq!(compose_info(&s, &draft).unwrap(), (10, 0));
        let cite = |r| v(vec![b(draft), list(vec![v(vec![n(r), b(W)])])]);
        assert_eq!(code_of(run(&mut s, &cx, CITE, &cite(1))), 0x3486);
        run(&mut s, &cx, CITE, &cite(2)).unwrap();
        w.accepted = 1;
        typed::put(&mut s, &keys::work(&draft), &w).unwrap();
        assert_eq!(code_of(run(&mut s, &cx, CITE, &cite(2))), 0x348e);
    }
    #[test]
    fn twin_threshold_replay_and_reveal() {
        let mut s = state(1);
        let h = TxHeader { rule_version: 19, ..t::wallet_header() };
        let params = params();
        let signer = t::wallet();
        let cx = t::cx(&h, &signer, &params);
        let list = Value::List;
        let wallet = chain_tx::testing::Wallet::from_seed(b"fixture-only-custody");
        let member = [5; 32];
        typed::put(&mut s, &keys::principal(&member), &t::principal()).unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&wallet.address()),
            &crate::typed::AddressBinding { principal_id: member, via: 1, ..Default::default() },
        )
        .unwrap();
        let set = v(vec![n(2), list(vec![b(member), b(t::P)]), Value::Bytes(vec![])]);
        run(&mut s, &cx, SET, &set).unwrap();
        let id = ids::object_id(&TX_ID, 0, 0x1767);
        let mut w = Work {
            status: Work::DRAFT,
            maker: t::P,
            creators: vec![t::P],
            birth_currency: params.currency_asset,
            expires_ms: T + 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        let opening = [7; 32];
        let salt = [3; 32];
        let plain = Abi::tagged("6529.NftSeal.v1").bytes32(&W).uint(1).bytes32(&opening).bytes32(&salt).hash();
        declare_world(&mut s, &cx, W, 1, id, 86400000, T, plain).unwrap();
        w.status = Work::OPEN;
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        let a = Statement {
            item: Item { work: W, class: 1, serial: 1 },
            audit: T,
            until: T + 30,
            hash: [12; 32],
            count: 1,
            expiry: T + 3,
            approvals: vec![],
        };
        let sig = wallet.sign(&statement_digest(&cx, &id, &a));
        let approval =
            v(vec![n(0), Value::Bytes(sig[..32].to_vec()), Value::Bytes(sig[32..64].to_vec()), n(sig[64].into())]);
        let body = |hash, approvals| {
            v(vec![
                b(W),
                n(1),
                n(1),
                n(a.audit.into()),
                n(a.until.into()),
                b(hash),
                n(1),
                n(a.expiry.into()),
                list(approvals),
            ])
        };
        assert_eq!(code_of(run(&mut s, &cx, CUSTODY, &body(a.hash, vec![]))), 0x34b8);
        assert_eq!(code_of(run(&mut s, &cx, CUSTODY, &body([9; 32], vec![approval.clone()]))), 0x34b8);
        let valid = body(a.hash, vec![approval]);
        run(&mut s, &cx, CUSTODY, &valid).unwrap();
        assert_eq!(code_of(run(&mut s, &cx, CUSTODY, &valid)), 0x1001);
        let open = |salt| v(vec![b(W), n(1), b(opening), b(salt)]);
        assert_eq!(code_of(run(&mut s, &cx, OPEN, &open(ZERO32))), 0x34bf);
        run(&mut s, &cx, OPEN, &open(salt)).unwrap();
        assert_eq!(code_of(run(&mut s, &cx, OPEN, &open(salt))), 0x34bb);
    }
    #[test]
    fn vault_slot_and_pooled_round_trip() {
        let mut s = state(1);
        let h = TxHeader { rule_version: 19, ..t::wallet_header() };
        let params = params();
        let signer = t::wallet();
        let cx = t::cx(&h, &signer, &params);
        let mut w = Work {
            status: Work::DRAFT,
            maker: t::P,
            creators: vec![t::P],
            birth_currency: params.currency_asset,
            expires_ms: T + 1,
            mutability: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        let holder = address_word(&ADDR);
        typed::put(
            &mut s,
            &keys::unit(&W, 1, 2),
            &Unit { status: Unit::HELD, holder, holder_count: 1, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::nft_class(&W, 2), &NftClass { numbering: 1, binding: 1, ..Default::default() })
            .unwrap();
        typed::put(
            &mut s,
            &keys::holding(&W, 2, &holder),
            &Holding { quantity: 10, locked: 1, avg_basis: 40, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::owned(1, &W, &holder), &crate::typed::Owned { quantity: 15, ..Default::default() })
            .unwrap();
        let l = Value::List;
        run(&mut s, &cx, COMPOSE, &v(vec![b(W), l(vec![v(vec![n(3), l(vec![v(vec![b(W), n(1)])])])]), n(0)])).unwrap();
        vault::declare_vaultable(&mut s, &cx, W, 1).unwrap();
        vault::declare_vaultable(&mut s, &cx, W, 2).unwrap();
        w.status = Work::OPEN;
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        let equip = |slot| v(vec![b(W), n(1), n(1), n(slot), b(W), n(1), n(2)]);
        let remove = v(vec![b(W), n(1), n(1), n(3)]);
        let pool = |q| v(vec![b(W), n(1), n(1), n(3), b(W), n(2), n(0), n(q)]);
        assert_eq!(code_of(go(&mut s, ADDR, T, EQUIP, &equip(2))), 0x3482);
        go(&mut s, ADDR, T, EQUIP, &equip(3)).unwrap();
        let legacy = keys::KeyBuilder::new(0xe128).b32(&W).u8(1).u64(1).build();
        assert_eq!(&get(&s, &legacy).unwrap().unwrap()[..4], [0xe1, 0x28, 0, 1]);
        assert!(get(&s, &keys::KeyBuilder::new(0x1744).b32(&W).u8(1).u64(1).build()).unwrap().is_none());
        let unit = |s: &State, i| typed::get::<Unit, _>(s, &keys::unit(&W, 1, i)).unwrap();
        let hash = unit(&s, 1).vault_hash;
        assert_ne!(hash, ZERO32);
        assert_eq!(unit(&s, 2).holder, ZERO32);
        assert_eq!(code_of(go(&mut s, ADDR, T, DEPOSIT, &pool(10))), 0x3405);
        go(&mut s, ADDR, T, DEPOSIT, &pool(6)).unwrap();
        assert_ne!(unit(&s, 1).vault_hash, hash);
        go(&mut s, ADDR, T + 1, WITHDRAW, &pool(3)).unwrap();
        go(&mut s, ADDR, T + 1, WITHDRAW, &pool(3)).unwrap();
        assert_eq!(unit(&s, 1).vault_hash, hash);
        go(&mut s, ADDR, T + 1, REMOVE, &remove).unwrap();
        assert!(get(&s, &legacy).unwrap().is_none());
        assert_eq!(unit(&s, 1).vault_hash, ZERO32);
        assert_eq!(unit(&s, 2).holder, holder);
        assert_eq!(unit(&s, 2).holder_count, 2);
        let h: Holding = typed::get(&s, &keys::holding(&W, 2, &holder)).unwrap();
        assert_eq!((h.quantity, h.avg_basis, h.locked), (10, 40, 1));
        let o: crate::typed::Owned = typed::get(&s, &keys::owned(1, &W, &holder)).unwrap();
        assert_eq!(o.quantity, 15);
    }
    #[test]
    fn recipe_rollback_and_carried_basis() {
        let mut s = state(0);
        let h = TxHeader { rule_version: 19, ..t::wallet_header() };
        let params = params();
        let signer = t::wallet();
        let cx = t::cx(&h, &signer, &params);
        let out = [7; 32];
        let w = Work {
            status: Work::OPEN,
            creators: vec![t::P],
            birth_currency: params.currency_asset,
            conservation_tier: 3,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&out), &w).unwrap();
        let p = crate::typed::Power { power: 1, holder: 1, rule: 1, ..Default::default() };
        typed::put(&mut s, &keys::covenant(&out), &crate::typed::Covenant { powers: vec![p], ..Default::default() })
            .unwrap();
        let c = NftClass {
            role: 7,
            variation: 1,
            supply_rule: 8,
            sale_handler: 8,
            binding: 1,
            numbering: 2,
            cap: 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::nft_class(&out, 1), &c).unwrap();
        let holder = address_word(&ADDR);
        let k = keys::holding(&W, 1, &holder);
        typed::put(&mut s, &k, &Holding { quantity: 5, avg_basis: 20, ..Default::default() }).unwrap();
        typed::put(&mut s, &keys::owned(1, &W, &holder), &crate::typed::Owned { quantity: 5, ..Default::default() })
            .unwrap();
        let l = Value::List;
        let decl = v(vec![
            b(out),
            l(vec![v(vec![n(1), b(W), n(1), n(0), n(2)])]),
            l(vec![v(vec![n(1), n(1)])]),
            n(0),
            n(0),
            n(1),
            l(vec![n(5000)]),
        ]);
        run(&mut s, &cx, DECLARE, &decl).unwrap();
        let recipe = |serials| v(vec![b(out), n(1), l(serials)]);
        assert_eq!(code_of(go(&mut s, ADDR, T, RUN, &recipe(vec![n(3)]))), 0x3483);
        assert_eq!(typed::get::<Holding, _>(&s, &k).unwrap().quantity, 5);
        go(&mut s, ADDR, T, RUN, &recipe(vec![])).unwrap();
        let u: Unit = typed::get(&s, &keys::unit(&out, 1, 1)).unwrap();
        assert_eq!((u.holder, u.basis, u.high_price, u.flags), (holder, 20, 20, Unit::PRIMARY_PENDING));
        assert_eq!(typed::get::<Holding, _>(&s, &k).unwrap().quantity, 3);
        assert_eq!(code_of(go(&mut s, ADDR, T, RUN, &recipe(vec![]))), 0x3484);
    }
    #[test]
    fn pot_rounding_claim_and_burn_disposal() {
        use crate::money;
        use chain_state::keys::HolderKind::{Address, Principal};
        let mut s = state(0);
        let h = TxHeader { rule_version: 19, ..t::wallet_header() };
        let params = params();
        let signer = t::wallet();
        let cx = t::cx(&h, &signer, &params);
        let holder = address_word(&ADDR);
        let asset = [7; 32];
        let mut w = Work {
            status: Work::DRAFT,
            creators: vec![t::P],
            maker: t::P,
            no_export: 1,
            birth_currency: params.currency_asset,
            expires_ms: T + 1,
            ..Default::default()
        };
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        typed::put(
            &mut s,
            &keys::nft_class(&W, 1),
            &NftClass { numbering: 1, binding: 1, minted: 5, pay_asset: asset, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::owned(1, &W, &holder), &crate::typed::Owned { quantity: 5, ..Default::default() })
            .unwrap();
        pot::declare(&mut s, &cx, W, 1, ZERO32).unwrap();
        w.status = Work::OPEN;
        typed::put(&mut s, &keys::work(&W), &w).unwrap();
        money::credit(&mut s, Principal, &t::P, &asset, 3_000_000).unwrap();
        let pay = |min| v(vec![b(W), n(1), b(asset), n(1_000_000), n(min), n(0)]);
        assert_eq!(t::code_of(run(&mut s, &cx, DISTRIBUTE, &pay(6))), 0x1001);
        run(&mut s, &cx, DISTRIBUTE, &pay(5)).unwrap();
        let claims = v(vec![Value::List(vec![v(vec![b(W), n(1)])])]);
        go(&mut s, ADDR, T, CLAIM, &claims).unwrap();
        assert_eq!(t::code_of(go(&mut s, ADDR, T, CLAIM, &claims)), 0x100c);
        assert_eq!(money::balance(&s, Address, &holder, &asset).unwrap(), 1_000_000);
        run(&mut s, &cx, DISTRIBUTE, &pay(5)).unwrap();
        let wallet = Signer::PreIdentity { address: ADDR };
        let op = chain_tx::nft_ops::NftBurn { work_id: W, class_index: 1, serial: 0, quantity: 1 };
        nft::burn(&mut s, &t::cx(&h, &wallet, &params), &op).unwrap();
        assert_eq!(money::balance(&s, Address, &holder, &asset).unwrap(), 2_000_000);
        run(&mut s, &cx, DISTRIBUTE, &pay(4)).unwrap();
        go(&mut s, ADDR, T, CLAIM, &claims).unwrap();
        assert_eq!(money::balance(&s, Address, &holder, &asset).unwrap(), 3_000_000);
        assert_eq!(money::balance(&s, Principal, &t::P, &asset).unwrap(), 0);
    }
    #[test]
    fn loan_refinance_and_setoff() {
        use crate::{
            money,
            typed::{AddressBinding, Owned, Resale, Split},
        };
        use chain_state::keys::HolderKind::{Address, Principal};
        const DAY: u64 = 86400000;
        let mut s = state(1);
        let params = params();
        let asset = params.currency_asset;
        let holder = address_word(&ADDR);
        let recipient = address_word(&[8; 20]);
        let c = NftClass {
            numbering: 2,
            binding: 1,
            minted: 1,
            resale: Resale { base: 1, rate_bps: 1000, ..Default::default() },
            ..Default::default()
        };
        typed::put(&mut s, &keys::nft_class(&W, 1), &c).unwrap();
        typed::put(&mut s, &keys::holding(&W, 1, &holder), &Holding { quantity: 1, ..Default::default() }).unwrap();
        typed::put(&mut s, &keys::owned(1, &W, &holder), &Owned { quantity: 1, ..Default::default() }).unwrap();
        let split = Split { shares: vec![chain_tx::nft_ops::Share { recipient_kind: 2, recipient, bps: 10000 }] };
        typed::put(&mut s, &keys::split(&W, 2), &split).unwrap();
        let id = ids::object_id(&TX_ID, 0, 0x1740);
        let uk = keys::unit(&W, 1, 1);
        let w: Work = typed::get(&s, &keys::work(&W)).unwrap();
        let u: Unit = typed::get(&s, &uk).unwrap();
        let bind = super::super::market::unit_bind(&super::super::market::work_bind(&W, &w), 1, 1, &u);
        for i in [2, 3] {
            typed::put(&mut s, &keys::principal(&[i; 32]), &t::principal()).unwrap();
            typed::put(
                &mut s,
                &keys::address_binding(&[i; 20]),
                &AddressBinding { principal_id: [i; 32], via: 1, ..Default::default() },
            )
            .unwrap();
            money::credit(&mut s, Principal, &[i; 32], &asset, 2000).unwrap();
        }
        let act = |s: &mut dyn StateWrite, i: u8, day: u64, code, body| {
            let h = TxHeader {
                rule_version: 19,
                key_id: address_word(&[i; 20]),
                key_type: 1,
                principal: [i; 32],
                ..Default::default()
            };
            let block = crate::params::Block { time_ms: T + day * DAY, ..BLOCK };
            run(s, &Cx { block: &block, ..t::cx(&h, &Signer::Wallet { address: [i; 20] }, &params) }, code, &body)
        };
        let offer = || {
            v(vec![
                b(W),
                n(1),
                n(1),
                b(asset),
                n(1000),
                n(1100),
                n(1500),
                n((30 * DAY).into()),
                n((T + DAY).into()),
                n((10 * DAY).into()),
                n(2000),
                n(0),
                b(ZERO32),
                b(bind),
            ])
        };
        let fund = |mode, pay, round, limit| v(vec![b(id), n(mode), n(pay), n(0), n(round), b(bind), n(limit)]);
        let settle = |mode, pay, right| v(vec![b(id), n(mode), n(pay), n(right)]);
        let release = || v(vec![b(id), n(1)]);
        act(&mut s, ADDR[0], 0, LIEN_SET, offer()).unwrap();
        assert_eq!(code_of(go(&mut s, ADDR, T, UNLOCK, &unlock())), 0x1002);
        act(&mut s, ADDR[0], 0, LIEN_RELEASE, release()).unwrap();
        act(&mut s, ADDR[0], 0, LIEN_SET, offer()).unwrap();
        assert_eq!(code_of(act(&mut s, 2, 0, LIEN_FUND, fund(1, 1000, 0, 99))), 0x349a);
        assert_eq!(code_of(act(&mut s, 2, 0, LIEN_FUND, fund(1, 1000, 1, 100))), 0x1001);
        // Simulate the currency boundary and inconsistent old collateral data.
        let mut switched = Params::new(Rules::rule19_preview(ZERO32));
        switched.rules.currency_asset = ids::asset_6529();
        let mut stale = chain_state::state::Overlay::new(&s);
        let mut new_work = w.clone();
        new_work.birth_currency = ids::asset_6529();
        typed::put(&mut stale, &keys::work(&W), &new_work).unwrap();
        let h = TxHeader {
            key_id: address_word(&[2; 20]),
            key_type: 1,
            principal: [2; 32],
            rule_version: 19,
            ..Default::default()
        };
        let signer = Signer::Wallet { address: [2; 20] };
        assert_eq!(code_of(run(&mut stale, &t::cx(&h, &signer, &switched), LIEN_FUND, &fund(1, 1000, 0, 100))), 0x3497);
        assert_eq!(money::balance(&stale, Principal, &[2; 32], &asset).unwrap(), 2000);
        act(&mut s, 2, 0, LIEN_FUND, fund(1, 1000, 0, 100)).unwrap();
        assert_eq!(code_of(act(&mut s, ADDR[0], 1, LIEN_RELEASE, release())), 0x3497);
        assert_eq!(code_of(act(&mut s, 2, 29, LIEN_SETTLE, settle(3, 0, 0))), 0x3497);
        act(&mut s, 2, 30, LIEN_SETTLE, settle(3, 0, 0)).unwrap();
        act(&mut s, 3, 35, LIEN_FUND, fund(2, 1100, 1, 110)).unwrap();
        assert_eq!(code_of(act(&mut s, ADDR[0], 36, LIEN_SETTLE, settle(2, 1209, 0))), 0x34a1);
        let mut paid = chain_state::state::Overlay::new(&s);
        money::credit(&mut paid, Principal, &t::P, &asset, 210).unwrap();
        act(&mut paid, ADDR[0], 37, LIEN_SETTLE, settle(2, 1210, 0)).unwrap();
        assert_eq!(typed::get::<Unit, _>(&paid, &uk).unwrap().flags, 0);
        act(&mut s, 3, 65, LIEN_SETTLE, settle(3, 0, 0)).unwrap();
        assert_eq!(code_of(act(&mut s, 3, 74, LIEN_SETTLE, settle(4, 0, 110))), 0x3497);
        assert_eq!(code_of(act(&mut s, 3, 75, LIEN_SETTLE, settle(4, 0, 109))), 0x349a);
        act(&mut s, 3, 75, LIEN_SETTLE, settle(4, 0, 110)).unwrap();
        let u: Unit = typed::get(&s, &uk).unwrap();
        assert_eq!((u.holder, u.basis, u.flags), (address_word(&[3; 20]), 1100, 0));
        assert_eq!(money::balance(&s, Principal, &t::P, &asset).unwrap(), 1000);
        assert_eq!(money::balance(&s, Principal, &[2; 32], &asset).unwrap(), 2100);
        assert_eq!(money::balance(&s, Principal, &[3; 32], &asset).unwrap(), 790);
        assert_eq!(money::balance(&s, Address, &recipient, &asset).unwrap(), 110);
    }
    #[test]
    fn vault_burn_guard_is_preview_only() {
        let mut s = state(1);
        let k = keys::unit(&W, 1, 1);
        let mut u: Unit = typed::get(&s, &k).unwrap();
        u.vault_hash = [12; 32];
        typed::put(&mut s, &k, &u).unwrap();
        let h = TxHeader { rule_version: 19, key_type: 1, key_id: address_word(&ADDR), ..Default::default() };
        let mut params = params();
        let signer = Signer::PreIdentity { address: ADDR };
        let op = chain_tx::nft_ops::NftBurn { work_id: W, class_index: 1, serial: 1, quantity: 1 };
        assert_eq!(code_of(nft::burn(&mut s, &t::cx(&h, &signer, &params), &op)), 0x3481);
        params.rules.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert!(enabled(&params.rules));
        params.rules.version = 18;
        assert!(!enabled(&params.rules));
    }
    #[test]
    fn malformed_and_wrong_rule() {
        let mut s = state(1);
        assert_eq!(code_of(go(&mut s, ADDR, T, LOCK, &lock(1, 2))), 0x010d);
        assert_eq!(code_of(go(&mut s, ADDR, T + 1, LOCK, &lock(1, 1))), 0x3478);
        assert_eq!(
            check(LOCK, &lock(1, 1), &TxHeader::default(), &Rules::nft_preview(ZERO32)).unwrap_err().code,
            0x0106
        );
        assert_eq!(parse(END, &v(vec![])).unwrap_err().code, 0x0101);
    }
}

fn valid_display_record(g: &Grant) -> bool {
    display_entry(g) && g.from != 0 && g.epoch != 0 && g.epoch != u32::MAX
}
/// Read-only synthetic snapshot. Never infer ownership or validity from cached grant bytes alone.
#[cfg(feature = "test-clock")]
pub fn display_active(
    s: &dyn StateView,
    r: &chain_tx::rules::Rules,
    item: Item,
    grantee: B32,
    now: u64,
) -> Result<Option<Grant>, Fail> {
    require(display_profile(r), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    require(item.work != ZERO32 && item.class != 0 && item.serial != 0, chain_tx::codes::FIELD_RULE, 3)?;
    require(grantee != ZERO32 && chain_tx::hash::word_address(&grantee).is_some(), chain_tx::codes::FIELD_RULE, 8)?;
    let p = Position::rights(s, item, ZERO32, r)?;
    let mut current = None;
    for g in &p.book.entries {
        // A plausible entry does not authenticate the remainder of the same grant book.
        if !valid_display_record(g) {
            return Err(corrupt().into());
        }
        if g.from <= now && p.live(g, now) {
            if current.is_some() {
                return Err(corrupt().into());
            }
            current = Some(*g);
        }
    }
    Ok(current.filter(|g| g.grantee == grantee))
}

pub mod attestor;

pub mod pool;

#[cfg(test)]
mod opt_in;
