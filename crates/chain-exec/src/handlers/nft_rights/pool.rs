//! Wallet title only. Never interpret a 1743 principal as a holding wallet.
use super::*;
use crate::typed::Principal;
use chain_tx::{
    codes,
    hash::word_address,
    nft_ops::{mutability, supply},
    nft_rights::pool as wire,
    rules::Rules,
};

pub fn opted(s: &dyn StateView, collection: &B32) -> Result<bool, Fail> {
    if *collection == ZERO32 {
        return Ok(false);
    }
    let Some(bytes) = get(s, &key(wire::MARKER, collection))? else { return Ok(false) };
    let mut expected = header(wire::MARKER);
    expected.push(1);
    if bytes != expected {
        return Err(corrupt().into());
    }
    Ok(true)
}

/// Court orders naming a pooled wallet go through the collection's
/// opt-in book, never the principal book at the same address bytes.
pub(in crate::handlers) fn court_strip(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    item: Item,
    holder: &B32,
    grantee: &B32,
) -> Result<(), Fail> {
    let work = marked(s, &item.work)?;
    let class = typed::get::<NftClass, _>(s, &keys::nft_class(&item.work, item.class))?;
    require(class.numbering == numbering::NONE, 0x341a, 3)?;
    let p = load(s, item, *holder, work, class)?;
    book::strip_position(s, cx, p, grantee)
}

fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &Value) -> Result<(), Fail> {
    let r = &cx.params.rules;
    let c = wire::collection(body, r)?;
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x1004, 0)) };
    require(address_word(address) == cx.header.key_id, 0x1004, 0)?;
    let id = ids::object_id(cx.tx_id, 0, ids::kind::COLLECTION);
    let k = key(wire::MARKER, &id);
    cx.meter.add(chain_tx::work::wallet_pool::create_extra(r))?;
    if records::exists(&*s, &keys::collection(&id))? || get(&*s, &k)?.is_some() {
        return Err(Fail::field(0x1001, 0));
    }
    // The original creator, fees, number assignment and event are unchanged.
    nft::collection_create(s, cx, &c)?;
    let mut bytes = header(wire::MARKER);
    bytes.push(1);
    save(s, &k, Some(bytes))
}

fn marked(s: &dyn StateView, id: &B32) -> Result<Work, Fail> {
    let work = typed::get::<Work, _>(s, &keys::work(id))?;
    require(work.status != 0, 0x1002, 1)?;
    require(opted(s, &work.collection_id)?, 0x3470, 1)?;
    Ok(work)
}

fn load(s: &dyn StateView, item: Item, holder: B32, work: Work, class: NftClass) -> Result<Position, Fail> {
    require(item.serial == 0, 0x010d, 3)?;
    require(holder != ZERO32 && word_address(&holder).is_some(), 0x010d, 4)?;
    let balance = typed::get::<Holding, _>(s, &keys::holding(&item.work, item.class, &holder))?;
    let family = wire::WALLET_BOOK;
    let mut index = key(family, &item.work);
    index.push(item.class);
    index.extend(holder);
    let book = if let Some(bytes) = get(s, &index)? {
        let b = Book::read_list(&bytes, family).map_err(|_| corrupt())?;
        if b.entries.is_empty() || b.held != 0 || b.holds != 0 || b.entries.iter().any(|e| e.right != 2) {
            return Err(corrupt().into());
        }
        b
    } else {
        Book::default()
    };
    book::validate(&book, None, &balance)?;
    Ok(Position { item, owner: holder, work, class, unit: None, balance, book, family, index })
}

pub fn snapshot(s: &dyn StateView, r: &Rules, item: Item, holder: B32, now: u64) -> Result<Vec<book::Row>, Fail> {
    require(r.private_pool() && r.runs(END, 2), codes::UNKNOWN_VERSION, 0)?;
    let work = marked(s, &item.work)?;
    let class = typed::get::<NftClass, _>(s, &keys::nft_class(&item.work, item.class))?;
    require(class.numbering == numbering::NONE, 0x341a, 3)?;
    let p = load(s, item, holder, work, class)?;
    Ok(p.book
        .entries
        .iter()
        .map(|&entry| {
            let in_force = entry.from <= now && now < entry.end;
            book::Row { entry, in_force, usable: in_force }
        })
        .collect())
}

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    let r = &cx.params.rules;
    wire::check(code, body, cx.header, r)?;
    if code == wire::CREATE {
        return create(s, cx, body);
    }
    let who = cx.header.principal;
    let t = cx.block.time_ms;
    let (wallet, member) = match cx.signer {
        Signer::Wallet { address } if who != ZERO32 => (address_word(address), false),
        Signer::Member { address } if who != ZERO32 && code == END => (address_word(address), true),
        Signer::PreIdentity { address } if who == ZERO32 && code == END => (address_word(address), false),
        _ => return Err(Fail::field(0x1004, 0)),
    };
    require(wallet == cx.header.key_id, 0x1004, 0)?;
    let principal = if who != ZERO32 {
        let signer = typed::get::<Principal, _>(s, &keys::principal(&who))?;
        let kind = if member { Principal::SHARED } else { Principal::PERSON };
        require(signer.kind == kind && signer.counts_as_active(), 0x1004, 0)?;
        Some(signer)
    } else {
        None
    };
    let beneficiary = |id: B32| principal.as_ref().is_some_and(|p| who == id || p.merged_from.contains(&id));
    match wire::action(code, body)? {
        Action::Grant(item, mut g) => {
            let work = marked(s, &item.work)?;
            let class = typed::get::<NftClass, _>(s, &keys::nft_class(&item.work, item.class))?;
            require(class.numbering != 0, 0x1002, 2)?;
            require(class.numbering == numbering::NONE && class.supply_rule == supply::FIXED, 0x341a, 3)?;
            require(work.status == Work::OPEN && work.mutability == mutability::FROZEN, 0x3410, 1)?;
            require(work.birth_currency == cx.params.currency_asset, 0x3411, 1)?;
            require(g.end > t && g.end - t <= r.max_grant_ms, 0x3478, 9)?;
            g.grantee = book::resolve(s, body, g.grantee)?;
            require(!beneficiary(g.grantee), 0x3408, 8)?;
            require(class.binding == binding::FREE && class.schedule_steps == 0, 0x348d, 10)?;
            let mut p = load(s, item, wallet, work, class)?;
            require(p.balance.quantity - p.balance.locked - p.balance.granted >= g.quantity, 0x3405, 4)?;
            if g.mode == 3 {
                locks::encumber(s, cx, item, &wallet, g.quantity)?;
            }
            g.epoch = 0;
            g.from = t;
            if book::append(&mut p, t, r.max_grants_per_unit, &g)?.is_some() {
                return Err(corrupt().into());
            }
            p.book.entries.push(g);
            p.event(cx, 48, who, g.grantee, g.quantity, u128::from(g.right) * 256 + u128::from(g.mode));
            book::commit(p, s)
        }
        Action::End(item, holder, g) => {
            // No grant-creation eligibility check on exits, including retired works.
            let work = marked(s, &item.work)?;
            let mut p = load(s, item, holder, work, NftClass::default())?;
            let i = p.book.entries.iter().position(|e| *e == g).ok_or(Fail::field(0x1002, 5))?;
            let stored = p.book.entries[i];
            let expired = t >= stored.end;
            if !(beneficiary(stored.grantee) || (who == ZERO32 && expired)) {
                require(!member && holder == wallet, 0x1004, 5)?;
                if who == ZERO32 {
                    let address = word_address(&wallet).ok_or_else(corrupt)?;
                    require(crate::money::bound_to(&*s, &address)?.is_none(), 0x1004, 5)?;
                }
                require(stored.may_end == 1 || expired, 0x3473, 5)?;
            }
            // The caller is the wallet when paying directly at principal zero.
            p.book.entries.remove(i);
            p.balance.granted = p.balance.granted.checked_sub(stored.quantity).ok_or_else(corrupt)?;
            let actor = if who == ZERO32 { wallet } else { who };
            p.event(cx, 49, actor, stored.grantee, stored.quantity, stored.right.into());
            book::commit(p, s)
        }
        _ => Err(Fail::field(codes::UNKNOWN_VERSION, 0)),
    }
}
