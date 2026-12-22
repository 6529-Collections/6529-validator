//! A delayed royalty change needs the power and every creator's authority.
use super::*;
use crate::{
    handlers::nft,
    heirs,
    typed::{Collection, Covenant},
};
use chain_tx::content_ops::{object_kind, slot, PowerCancel, HOLDER_PATH};

pub fn lower_or_equal(r: &Resale, n: &Resale) -> bool {
    if n.base == no::resale_base::NONE {
        return true;
    }
    let rates = if r.base == no::resale_base::PRICE {
        u32::from(n.rate_bps) + u32::from(n.price_rate_bps) <= u32::from(r.rate_bps)
    } else {
        n.rate_bps <= r.rate_bps && n.price_rate_bps <= r.price_rate_bps
    };
    r.base != 0
        && n.base >= r.base
        && rates
        && n.min_per_sale <= r.min_per_sale
        && (r.max_per_sale == 0 || n.max_per_sale != 0 && n.max_per_sale <= r.max_per_sale)
        && (r.term_end_ms == 0 || n.term_end_ms != 0 && n.term_end_ms <= r.term_end_ms)
}
fn work(s: &dyn StateView, cx: &Cx<'_>, id: &B32, f: u32) -> Result<Work, Fail> {
    let wk = keys::work(id);
    if !records::exists(s, &wk)? {
        return Err(Fail::field(codes::NOT_FOUND, f));
    }
    let w = typed::get::<Work, _>(s, &wk)?;
    if retired(cx.params, &w.birth_currency) {
        return Err(Fail::field(codes::WORK_RETIRED, f));
    }
    Ok(w)
}
pub(super) fn lower(s: &mut dyn StateWrite, cx: &Cx<'_>, a: &[Value]) -> Result<(), Fail> {
    let Signer::Wallet { address } = cx.signer else { return Err(Fail::field(0x020d, 0)) };
    let id = a[0].as_b32().ok_or(BAD)?;
    let ci = a[1].as_uint().ok_or(BAD)? as u8;
    let r = a[2].as_struct().and_then(no::ResaleTerms::from_fields).ok_or(BAD)?;
    let n = Resale {
        base: r.base,
        rate_bps: r.rate_bps,
        price_rate_bps: r.price_rate_bps,
        min_per_sale: r.min_per_sale,
        max_per_sale: r.max_per_sale,
        term_end_ms: r.term_end_ms,
        flags: 0,
    };
    let now = cx.block.time_ms;
    let p = cx.header.principal;
    let mut w = work(&*s, cx, &id, 1)?;
    if w.status != Work::OPEN {
        return Err(Fail::field(codes::WORK_NOT_OPEN, 1));
    }
    let ck = keys::nft_class(&id, ci);
    if !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let mut c = typed::get::<NftClass, _>(&*s, &ck)?;
    let cov = typed::get::<Covenant, _>(&*s, &keys::covenant(&id))?;
    let coll = if w.collection_id == ZERO32 {
        None
    } else {
        Some(typed::get_present::<Collection, _>(&*s, &keys::collection(&w.collection_id), "a work's collection")?)
    };
    let power =
        nft::in_force(&cov, coll.as_ref(), no::power::ROYALTY, now).ok_or(Fail::field(codes::POWER_NOT_HELD, 1))?;
    let aliases = heirs::aliases(&*s, cx.params, &p)?;
    let acts = |x: &B32| *x != ZERO32 && (*x == p || aliases.contains(x));
    if !acts(&nft::holder_principal(power, &w)) {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    }
    if w.creators.is_empty() || !w.creators.iter().all(acts) {
        return Err(Fail::field(0x343c, 1));
    }
    if c.next_resale_ms > now {
        return Err(Fail::field(0x100c, 2));
    }
    if c.next_resale_ms != 0 {
        c.resale = c.next_resale;
    }
    if !lower_or_equal(&c.resale, &n) {
        return Err(Fail::field(0x343a, 3));
    }
    if c.resale == n {
        return Err(Fail::field(0x100c, 3));
    }
    c.next_resale = n;
    c.next_resale_ms = now.checked_add(u64::from(cov.delay_days) * sealed::DAY).ok_or(Fail::field(codes::LIMIT, 2))?;
    c.resale_act_by = p;
    c.resale_act_wallet = holder_of(address);
    w.provenance_root =
        event_root(&w.provenance_root, 23, now, cx.tx_id, &p, &ZERO32, ci.into(), c.next_resale_ms.into());
    typed::put(s, &ck, &c)?;
    typed::put(s, &keys::work(&id), &w)?;
    Ok(())
}

pub fn cancel_resale(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &PowerCancel) -> Result<(), Fail> {
    let wallet = match cx.signer {
        Signer::Wallet { address } => Some(holder_of(address)),
        Signer::Member { .. } if cx.params.joint_19() => None,
        _ => return Err(Fail::field(0x020d, 0)),
    };
    if o.slot != slot::RESALE || o.object_kind != object_kind::WORK || o.creator != HOLDER_PATH || o.index == 0 {
        return Err(Fail::field(0x10d, 3));
    }
    let p = cx.header.principal;
    let now = cx.block.time_ms;
    let mut w = work(&*s, cx, &o.object_id, 2)?;
    let ck = keys::nft_class(&o.object_id, o.index);
    if cx.params.rules.joint_19() && !records::exists(&*s, &ck)? {
        return Err(Fail::field(codes::ACT_NOT_PENDING, 4));
    }
    let mut c = typed::get::<NftClass, _>(&*s, &ck)?;
    if now >= c.next_resale_ms {
        return Err(Fail::field(codes::ACT_NOT_PENDING, 4));
    }
    if !crate::handlers::nft_rights::cancel_approval(s, cx, o.object_id, o.index)? {
        if !heirs::acts_for(&*s, cx.params, &p, &c.resale_act_by)? {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
        }
        if wallet == Some(c.resale_act_wallet) {
            return Err(Fail::field(codes::CANCEL_SAME_WALLET, 0));
        }
    }
    c.next_resale = Resale::default();
    c.next_resale_ms = 0;
    c.resale_act_by = ZERO32;
    c.resale_act_wallet = ZERO32;
    w.provenance_root = event_root(
        &w.provenance_root,
        nft::event::ACT_CANCELLED,
        now,
        cx.tx_id,
        &p,
        &ZERO32,
        1024 + u64::from(o.index),
        o.creator.into(),
    );
    typed::put(s, &ck, &c)?;
    typed::put(s, &keys::work(&o.object_id), &w)?;
    Ok(())
}
