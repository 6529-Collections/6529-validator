//! Close a class, change its controller, or return held sends.
use super::*;
use chain_tx::nft_works::{self, Action};
use chain_tx::schema::Value;

mod blob;
pub use blob::retire_one;
mod care;
pub(in crate::handlers) use care::conserve_authorized;
mod claims;
mod program;
pub(crate) mod seed;

fn key(family: u16, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = family.to_be_bytes().to_vec();
    for part in parts {
        k.extend_from_slice(part);
    }
    k
}

fn load(s: &dyn StateView, k: &[u8]) -> Result<Option<Vec<u8>>, Fail> {
    let Some(row) = s.get(k).map_err(records::AccessError::from)? else { return Ok(None) };
    if row.len() < 4 || row[..2] != k[..2] || row[2..4] != [0, 1] {
        return Err(ExecError::Invariant("unexpected NFT record version").into());
    }
    Ok(Some(row[4..].to_vec()))
}

fn store(s: &mut dyn StateWrite, k: &[u8], data: &[u8]) -> Result<(), Fail> {
    let v = [&k[..2], &[0, 1], data].concat();
    s.set(k, v).map_err(records::AccessError::from)?;
    Ok(())
}

fn counter_value(s: &dyn StateView, k: &[u8]) -> Result<u64, Fail> {
    let Some(data) = load(s, k)? else { return Ok(0) };
    Ok(u64::from_be_bytes(data.try_into().map_err(|_| ExecError::Invariant("invalid NFT count"))?))
}

const DAY: u64 = 86_400_000;

pub fn run(s: &mut dyn StateWrite, cx: &Cx<'_>, code: u16, body: &Value) -> Result<(), Fail> {
    nft_works::check(code, body, cx.header, cx.params)?;
    if code == nft_works::BLOB_PUT && cx.params.joint_19() {
        if !matches!(cx.signer, Signer::Wallet { .. } | Signer::Member { .. }) {
            return Err(Reject::new(codes::KEY_CLASS).into());
        }
        return blob::put(s, cx, &nft_works::blob::parse_at(body, cx.params)?);
    }
    let action = nft_works::action_at(code, body, cx.params)?;
    if let Action::Refuse(ids) = action {
        let Signer::PreIdentity { address } = cx.signer else { return Err(Reject::new(codes::KEY_CLASS).into()) };
        return refuse(s, cx, holder_of(address), &ids);
    }
    if let Action::Accept(id, show, i, replace) = action {
        let wallet = match cx.signer {
            Signer::Wallet { address } => Some(holder_of(address)),
            Signer::Member { .. } if cx.params.joint_19() => None,
            _ => return Err(Reject::new(codes::KEY_CLASS).into()),
        };
        return claims::accept(s, cx, id, show, i, replace, wallet);
    }
    let Signer::Wallet { address } = cx.signer else { return Err(Reject::new(codes::KEY_CLASS).into()) };
    let wallet = holder_of(address);
    match action {
        Action::Attest(x) => claims::attest(s, cx, &x, wallet),
        Action::Revoke(id, i) => claims::revoke(s, cx, id, i),
        Action::Catalogue(id, status, note) => claims::catalogue(s, cx, id, status, note),
        Action::Terms(x) => seed::set(s, cx, &x),
        Action::Finalize(id, index, serials) => seed::finalize(s, cx, id, index, &serials),
        Action::Script(x) => program::script(s, cx, &x),
        Action::Machine(x) => program::machine(s, cx, &x),
        Action::Fire(x) => program::fire(s, cx, &x, wallet),
        Action::Care(x) => care::apply(s, cx, &x, address),
        Action::Blob(chunk) => blob::put(s, cx, &chunk),
        Action::Individuate(id, index) => individuate(s, cx, id, index, wallet),
        Action::Close(id, index) => close(s, cx, id, index, wallet, None),
        Action::Control { kind, id, offer } => control(s, cx, kind, id, offer, wallet),
        _ => Err(Reject::new(codes::UNKNOWN_OP).into()),
    }
}

fn refuse(s: &mut dyn StateWrite, cx: &Cx<'_>, recipient: B32, ids: &[B32]) -> Result<(), Fail> {
    let mut returns = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        if cx.params.rules.joint_19() {
            cx.meter.add(chain_tx::work::nft::receipt_end(cx.params.prices()))?;
        }
        let k = keys::receipt(id);
        if !records::exists(&*s, &k)? {
            continue;
        }
        let r = typed::get::<Receipt, _>(&*s, &k)?;
        if r.recipient != recipient {
            return Err(rule(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, i as u32 + 1));
        }
        returns.push((id, r));
    }
    for (id, r) in returns {
        settle(s, cx.block.time_ms, cx.tx_id, (id, &r), &r.sender, None, Some(&cx.params.rules))?;
    }
    Ok(())
}

fn deadline(now: u64, days: u8) -> Result<u64, Fail> {
    now.checked_add(u64::from(days) * DAY).ok_or_else(arithmetic)
}

pub(in crate::handlers) fn close_authorized(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    index: u8,
    body: &Value,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    let Signer::Wallet { address } = cx.signer else { return Err(Reject::new(codes::KEY_CLASS).into()) };
    close(s, cx, id, index, holder_of(address), Some(body))
}

fn close(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    id: B32,
    index: u8,
    wallet: B32,
    authorization: Option<&Value>,
) -> Result<(), Fail> {
    let p = cx.header.principal;
    let tau = cx.block.time_ms;
    let mut work = existing_work(&*s, &id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    if work.status != Work::OPEN {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    let mut class = existing_class(&*s, &id, index)?;
    let cov = covenant_of(&*s, &id)?;
    let coll = collection_of(&*s, &work)?;
    let power = in_force(&cov, coll.as_ref(), no::power::MINT, tau).ok_or(Fail::field(codes::POWER_NOT_HELD, 1))?;
    let (actor, wallet) = if let Some(_body) = authorization {
        {
            use crate::handlers::beyond::authority::{self, Who};
            let who = Who::Holder(no::power::MINT);
            authority::authorize(s, cx, &id, who, nft_works::CLASS_CLOSE, _body, 3)?;
            work = existing_work(s, &id, 1)?;
            authority::actor(s, cx, &id, who)?
        }
    } else {
        if chain_tx::actions::active(cx.params)
            && work.state_root != ZERO32
            && crate::handlers::beyond::roles::work_flags(s, &id, tau)? & (1 << 5) != 0
        {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
        if !heirs::acts_for(&*s, cx.params, &p, &holder_principal(power, &work))? {
            return Err(Fail::field(codes::POWER_NOT_HELD, 1));
        }
        (p, wallet)
    };
    if class.closes_ms != 0 {
        return Err(Reject::new(codes::NO_CHANGE).into());
    }
    let sale_open = if cx.params.rules.joint_19() {
        crate::handlers::market::joint::has_sale(&*s, &id, index)?
    } else {
        let class_id = ids::derived_id(&id, index.into(), 0x1710);
        let mut sale = 0xe112u16.to_be_bytes().to_vec();
        sale.extend_from_slice(&class_id);
        records::exists(&*s, &sale)?
    };
    if sale_open {
        return Err(Fail::field(0x343d, 2));
    }
    class.closes_ms = deadline(tau, cov.delay_days)?;
    if chain_tx::actions::active(cx.params) && class.supply_rule == chain_tx::beyond::classes::SERIAL {
        work.unbounded_classes =
            work.unbounded_classes.checked_sub(1).ok_or(ExecError::Invariant("serial class close count"))?;
    }
    class.close_by = actor;
    class.close_wallet = wallet;
    work.provenance_root =
        event_root(&work.provenance_root, 4, tau, cx.tx_id, &actor, &ZERO32, index.into(), class.closes_ms.into());
    typed::put(s, &keys::nft_class(&id, index), &class)?;
    typed::put(s, &keys::work(&id), &work)?;
    Ok(())
}

struct Control {
    current: B32,
    pending: B32,
    time: u64,
    wallet: B32,
    root: B32,
}
impl Control {
    fn change(
        &mut self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        delay: u8,
        offer: Option<B32>,
        wallet: B32,
    ) -> Result<(), Fail> {
        let p = cx.header.principal;
        let tau = cx.block.time_ms;
        let authority = if offer.is_some() { self.current } else { self.pending };
        if authority == ZERO32 || !heirs::acts_for(s, cx.params, &p, &authority)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
        }
        if let Some(new) = offer {
            if new == p {
                if self.pending == ZERO32 {
                    return Err(Fail::field(codes::NO_CHANGE, 3));
                }
                self.root = event_root(&self.root, event::ACT_CANCELLED, tau, cx.tx_id, &p, &ZERO32, 3 * 256, 255);
            } else {
                if new == self.pending {
                    return Err(Fail::field(codes::NO_CHANGE, 3));
                }
                if !creator_ok(s, &new)? {
                    return Err(Fail::field(codes::TARGET_INACTIVE, 3));
                }
                self.pending = new;
                self.time = tau;
                self.wallet = wallet;
                self.root = event_root(&self.root, 7, tau, cx.tx_id, &p, &new, 0, 0);
                return Ok(());
            }
        } else {
            if tau < deadline(self.time, delay)? {
                return Err(Fail::field(0x3421, 2));
            }
            self.root = event_root(&self.root, 8, tau, cx.tx_id, &self.current, &p, 0, 0);
            self.current = p;
        }
        self.time = 0;
        self.wallet = ZERO32;
        self.pending = ZERO32;
        Ok(())
    }
}

fn control(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    kind: u8,
    id: B32,
    offer: Option<B32>,
    wallet: B32,
) -> Result<(), Fail> {
    if kind == 1 {
        let mut w = existing_work(&*s, &id, 2)?;
        if retired(cx, &w.birth_currency) {
            return Err(Reject::new(codes::WORK_RETIRED).into());
        }
        if offer.is_some() && w.status != Work::OPEN {
            return Err(Reject::new(codes::WORK_NOT_OPEN).into());
        }
        // The delay belongs to acceptance, not an offer or withdrawal.
        let delay = if cx.params.rules.joint_19() && offer.is_some() { 0 } else { covenant_of(&*s, &id)?.delay_days };
        let mut c = Control {
            current: w.controller,
            pending: w.pending_controller,
            time: w.offer_ms,
            wallet: w.offer_wallet,
            root: w.provenance_root,
        };
        c.change(s, cx, delay, offer, wallet)?;
        (w.controller, w.pending_controller, w.offer_ms, w.offer_wallet, w.provenance_root) =
            (c.current, c.pending, c.time, c.wallet, c.root);
        typed::put(s, &keys::work(&id), &w)?;
    } else {
        let key = keys::collection(&id);
        if !records::exists(&*s, &key)? {
            return Err(Fail::field(codes::NOT_FOUND, 2));
        }
        let mut w = typed::get::<Collection, _>(&*s, &key)?;
        if retired(cx, &w.birth_currency) {
            return Err(Reject::new(codes::WORK_RETIRED).into());
        }
        let mut c = Control {
            current: w.controller,
            pending: w.pending_controller,
            time: w.offer_ms,
            wallet: w.offer_wallet,
            root: w.provenance_root,
        };
        c.change(s, cx, w.delay_days.max(w.work_delay_max), offer, wallet)?;
        (w.controller, w.pending_controller, w.offer_ms, w.offer_wallet, w.provenance_root) =
            (c.current, c.pending, c.time, c.wallet, c.root);
        typed::put(s, &key, &w)?;
    }
    Ok(())
}

pub(super) fn check_class(s: &dyn StateView, work: &Work, o: &ClassAdd, joint: bool) -> Result<(), Fail> {
    if o.supply_rule == no::supply::MARKET
        && work.mutability == no::mutability::DECLARED
        && load(s, &if joint { keys::nft_machine(&o.work_id) } else { key(0xe105, &[&o.work_id]) })?
            .is_some_and(|v| v.first() == Some(&1))
    {
        return Err(Fail::field(0x3453, 4));
    }
    Ok(())
}

pub(super) fn drop_draft(
    s: &mut dyn StateWrite,
    id: &B32,
    classes: u8,
    rules: &chain_tx::rules::Rules,
) -> Result<(), Fail> {
    let joint = rules.joint_19();
    let active = chain_tx::actions::active(rules);
    if !joint || active {
        seed::discard(s, id, classes, active)?;
    }
    let drafts = if joint {
        [keys::nft_script_set(id), keys::nft_machine(id)]
    } else {
        [key(0xe102, &[id]), key(0xe105, &[id])]
    };
    for k in drafts {
        if records::exists(&*s, &k)? {
            records::remove(s, &k)?;
        }
    }
    Ok(())
}

pub(super) fn cancel(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &chain_tx::content_ops::PowerCancel,
    wallet: Option<B32>,
) -> Result<(), Fail> {
    cancel_inner(s, cx, o, wallet, None)
}

pub(in crate::handlers) fn cancel_authorized(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &chain_tx::content_ops::PowerCancel,
    body: &Value,
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    use crate::handlers::beyond::authority::{self, Who};
    let who = Who::Holder(no::power::MINT);
    authority::authorize(s, cx, &o.object_id, who, chain_tx::ops::code::POWER_CANCEL, body, 6)?;
    let (actor, wallet) = authority::actor(s, cx, &o.object_id, who)?;
    cancel_inner(s, cx, o, Some(wallet), Some(actor))
}

fn cancel_inner(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &chain_tx::content_ops::PowerCancel,
    wallet: Option<B32>,
    authorized: Option<B32>,
) -> Result<(), Fail> {
    use chain_tx::content_ops::{object_kind, slot, HOLDER_PATH};
    let id = o.object_id;
    let p = cx.header.principal;
    let tau = cx.block.time_ms;
    let missing = Fail::field(codes::ACT_NOT_PENDING, 4);
    let check = |s: &dyn StateView, sender: &B32, by: &B32| -> Result<(), Fail> {
        if !heirs::acts_for(s, cx.params, &p, sender)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
        }
        if wallet == Some(*by) {
            return Err(Fail::field(codes::CANCEL_SAME_WALLET, 0));
        }
        Ok(())
    };
    let advance = |root: &B32| {
        event_root(
            root,
            event::ACT_CANCELLED,
            tau,
            cx.tx_id,
            &p,
            &ZERO32,
            u64::from(o.slot) * 256 + u64::from(o.index),
            o.creator.into(),
        )
    };
    if o.creator != HOLDER_PATH {
        return Err(Fail::field(codes::FIELD_RULE, 5));
    }
    if o.object_kind == object_kind::COLLECTION && o.slot == slot::CONTROL_OFFER {
        let k = keys::collection(&id);
        if !records::exists(&*s, &k)? {
            return Err(Fail::field(codes::NOT_FOUND, 2));
        }
        let mut c = typed::get::<Collection, _>(&*s, &k)?;
        if retired(cx, &c.birth_currency) {
            return Err(Fail::field(codes::WORK_RETIRED, 2));
        }
        if c.pending_controller == ZERO32 {
            return Err(missing);
        }
        check(&*s, &c.controller, &c.offer_wallet)?;
        (c.pending_controller, c.offer_ms, c.offer_wallet) = (ZERO32, 0, ZERO32);
        c.provenance_root = advance(&c.provenance_root);
        typed::put(s, &k, &c)?;
        return Ok(());
    }
    if o.object_kind != object_kind::WORK {
        return Err(shut(1));
    }
    let mut w = existing_work(&*s, &id, 2)?;
    if retired(cx, &w.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, 2));
    }
    if o.slot == slot::CONTROL_OFFER {
        if w.pending_controller == ZERO32 {
            return Err(missing);
        }
        check(&*s, &w.controller, &w.offer_wallet)?;
        (w.pending_controller, w.offer_ms, w.offer_wallet) = (ZERO32, 0, ZERO32);
    } else if o.slot == slot::CLASS_CLOSE {
        let k = keys::nft_class(&id, o.index);
        if cx.params.rules.joint_19() && !records::exists(&*s, &k)? {
            return Err(missing);
        }
        let mut c = typed::get::<NftClass, _>(&*s, &k)?;
        if tau >= c.closes_ms {
            return Err(missing);
        }
        if chain_tx::actions::active(cx.params) && authorized.is_none() {
            let cov = covenant_of(s, &id)?;
            let legacy =
                cov.powers.iter().find(|x| x.power == no::power::MINT).is_some_and(|x| matches!(x.holder, 1 | 2));
            if !legacy || c.close_wallet == ZERO32 {
                return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
            }
        }
        match authorized {
            // Only the same office under a fresh authorization can undo
            // a collective act. A submitting wallet is never its owner.
            Some(actor) if c.close_wallet == ZERO32 => {
                if actor != c.close_by || wallet != Some(ZERO32) {
                    return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
                }
            }
            _ => check(&*s, &c.close_by, &c.close_wallet)?,
        }
        if chain_tx::actions::active(cx.params) && c.supply_rule == chain_tx::beyond::classes::SERIAL {
            w.unbounded_classes =
                w.unbounded_classes.checked_add(1).ok_or(ExecError::Invariant("serial class cancellation count"))?;
        }
        (c.closes_ms, c.close_by, c.close_wallet) = (0, ZERO32, ZERO32);
        typed::put(s, &k, &c)?;
    } else {
        return Err(shut(3));
    }
    w.provenance_root = advance(&w.provenance_root);
    typed::put(s, &keys::work(&id), &w)?;
    Ok(())
}

fn individuate(s: &mut dyn StateWrite, cx: &Cx<'_>, id: B32, index: u8, wallet: B32) -> Result<(), Fail> {
    let mut work = existing_work(&*s, &id, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    if work.status != Work::OPEN {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    let class = existing_class(&*s, &id, index)?;
    if class.numbering != no::numbering::ON_CLAIM {
        return Err(Reject::new(0x3469).into());
    }
    let hk = keys::holding(&id, index, &wallet);
    let mut h = typed::get::<Holding, _>(&*s, &hk)?;
    if h.quantity.saturating_sub(h.locked).saturating_sub(h.granted).saturating_sub(h.unplaced_qty) == 0 {
        return Err(Reject::new(codes::INSUFFICIENT_HOLDING).into());
    }
    let quantity = h.quantity;
    let basis = h.avg_basis;
    let acquired = h.avg_acquired_ms;
    let primary = quantity.checked_sub(h.unplaced_qty).ok_or_else(arithmetic)? == h.primary_qty;
    if primary {
        h.primary_qty = h.primary_qty.checked_sub(1).ok_or_else(arithmetic)?;
    }
    let tau = cx.block.time_ms;
    let high = if super::lots::active(&class, tau) { super::lots::take(&mut h, 1, true)?[0].high } else { basis };
    let mut clock = Clock {
        quantity: quantity.into(),
        avg_acquired_ms: acquired,
        last_update_ms: h.last_update_ms,
        qty_ms: h.qty_ms,
    };
    clock.dispose(1, tau)?;
    h.quantity -= 1;
    h.last_update_ms = tau;
    h.qty_ms = clock.qty_ms;
    let version =
        typed::get::<typed::HoldingVersion, _>(&*s, &keys::holding_version(&id, index, &wallet))?.version.max(1);
    let k = if cx.params.joint_19() { keys::nft_count(1, &id, index) } else { key(0xe108, &[&[1], &id, &[index]]) };
    let serial = counter_value(&*s, &k)?.checked_add(1).ok_or_else(arithmetic)?;
    let uk = keys::unit(&id, index, serial);
    if serial > class.minted || records::exists(&*s, &uk)? {
        return Err(ExecError::Invariant("invalid claim serial").into());
    }
    let event = |root: &B32| event_root(root, 44, tau, cx.tx_id, &wallet, &ZERO32, index.into(), serial.into());
    let unit = Unit {
        holder: wallet,
        status: Unit::HELD,
        acquired_ms: acquired,
        basis: basis.min(high),
        high_price: high,
        holder_count: 1,
        flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
        content_version: version,
        history_root: event(&ZERO32),
        ..Unit::default()
    };
    work.provenance_root = event(&work.provenance_root);
    if h.quantity == 0 && h.open_receipts == 0 {
        records::remove(s, &hk)?;
    } else {
        typed::put(s, &hk, &h)?;
    }
    typed::put(s, &uk, &unit)?;
    typed::put(s, &keys::work(&id), &work)?;
    store(s, &k, &serial.to_be_bytes())
}
