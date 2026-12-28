//! Storage receipts bind every draw to the same terms and lifetime cost.
use super::*;
use crate::{held_money, typed::Care};
use chain_tx::nft_works::care::CareAction;

fn permitted(s: &dyn StateView, cx: &Cx<'_>, work: &Work, x: &CareAction, wallet: &B32) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let allowed = match x.role {
        1 => {
            let cov = covenant_of(s, &x.work)?;
            let coll = collection_of(s, work)?;
            if let Some(power) = in_force(&cov, coll.as_ref(), no::power::CONSERVE, cx.block.time_ms) {
                heirs::acts_for(s, cx.params, p, &holder_principal(power, work))?
            } else {
                false
            }
        }
        2 => {
            let aliases = heirs::aliases(s, cx.params, p)?;
            work.creators.iter().any(|c| c == p || aliases.contains(c))
        }
        3 => {
            let own = typed::get::<Owned, _>(s, &keys::owned(Owned::WORK, &x.work, wallet))?;
            own.quantity > 0
                && own
                    .avg_acquired_ms
                    .checked_add(if cx.params.joint_19() { cx.params.endow_holder_age_ms } else { 90 * DAY })
                    .is_some_and(|aged| aged <= cx.block.time_ms)
        }
        _ => false,
    };
    if allowed {
        return Ok(());
    }
    if x.amount != 0 {
        return Err(Fail::field(0x3461, 2));
    }
    if x.role == 1 {
        return Err(Fail::field(codes::POWER_NOT_HELD, 1));
    }
    Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 8))
}

fn terms(x: &CareAction) -> Vec<u8> {
    let mut out = vec![x.funding];
    out.extend(x.start.to_be_bytes());
    out.extend(x.end.to_be_bytes());
    out.extend(x.cost.to_be_bytes());
    out
}

fn entry(x: &CareAction, p: B32, tau: u64) -> Vec<u8> {
    let mut buf = vec![x.kind, x.item, x.family, x.role, 1];
    buf.extend(p);
    buf.extend(tau.to_be_bytes());
    buf.extend(x.rendition);
    buf.extend(x.record);
    buf.extend((x.cid.len() as u32).to_be_bytes());
    buf.extend(&x.cid);
    buf.extend(terms(x));
    buf.extend(x.amount.to_be_bytes());
    buf
}

fn update_draw(s: &dyn StateView, cx: &Cx<'_>, x: &CareAction, k: &[u8]) -> Result<Vec<u8>, Fail> {
    let bad = ExecError::Invariant("a receipt index without a storage receipt");
    let mut row = load(s, k)?.filter(|r| r.len() >= 162 && r[0] == 9).ok_or(bad)?;
    let owner = row[5..37].try_into().expect("a checked receipt");
    if !heirs::acts_for(s, cx.params, &cx.header.principal, &owner)? {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 7));
    }
    let n = row.len();
    if row[2] != x.family || row[45..77] != x.rendition || row[77..109] != x.record || row[n - 49..n - 16] != terms(x) {
        return Err(Fail::field(codes::STALE_VERSION, 7));
    }
    let prev = u128::from_be_bytes(row[n - 16..].try_into().expect("last 16 bytes"));
    let total = prev.checked_add(x.amount).filter(|v| *v <= x.cost).ok_or(Fail::field(0x3462, 3))?;
    row[n - 16..].copy_from_slice(&total.to_be_bytes());
    Ok(row)
}

fn check_draw(cx: &Cx<'_>, care: &mut Care, x: &CareAction, balance: u128, tau: u64) -> Result<(), Fail> {
    let bps = if cx.params.joint_19() { u128::from(cx.params.endow_draw_bps) } else { 1_000 };
    let cap = (balance / 10_000) * bps + (balance % 10_000) * bps / 10_000;
    if x.amount > if x.role == 3 { cap } else { balance } {
        return Err(Fail::field(0x3462, 3));
    }
    if x.role == 3 {
        if care
            .last_holder_draw_ms
            .checked_add(if cx.params.joint_19() { cx.params.endow_draw_gap_ms } else { 30 * DAY })
            .is_none_or(|due| tau < due)
        {
            return Err(Fail::field(0x3462, 2));
        }
        care.last_holder_draw_ms = tau;
    } else {
        care.last_artist_draw_ms = tau;
    }
    care.drawn = care.drawn.checked_add(x.amount).ok_or_else(arithmetic)?;
    Ok(())
}

pub fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, x: &CareAction, w: &[u8; 20]) -> Result<(), Fail> {
    apply_inner(s, cx, x, w, false)
}

/// The signed office path never authorizes moving money from the endowment.
pub(in crate::handlers) fn conserve_authorized(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    x: &CareAction,
    w: &[u8; 20],
) -> Result<(), Fail> {
    if !chain_tx::actions::active(cx.params) {
        return Err(Fail::field(chain_tx::codes::UNKNOWN_VERSION, 0));
    }
    if x.amount != 0 || x.kind == 0 {
        return Err(Fail::field(codes::FIELD_RULE, 2));
    }
    apply_inner(s, cx, x, w, true)
}

fn apply_inner(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    x: &CareAction,
    w: &[u8; 20],
    authorized: bool,
) -> Result<(), Fail> {
    let tau = cx.block.time_ms;
    let p = cx.header.principal;
    let mut work = existing_work(&*s, &x.work, 1)?;
    if retired(cx, &work.birth_currency) {
        return Err(Reject::new(codes::WORK_RETIRED).into());
    }
    if work.status != Work::OPEN {
        return Err(Reject::new(codes::WORK_NOT_OPEN).into());
    }
    if chain_tx::actions::active(cx.params) {
        use crate::handlers::beyond::authority;
        if authority::terms(s, &x.work)?.features & (1 << 5) == 0 {
            return Err(Fail::field(0x3801, 1));
        }
        if x.role == 1 && !authorized {
            if x.amount == 0 && authority::declared(s, &x.work)? {
                return Err(Fail::field(0x3803, 1));
            }
            if work.state_root != ZERO32 {
                authority::in_force(s, cx, &x.work, no::power::CONSERVE)?;
            }
        }
    }
    let cur = work.birth_currency;
    let wallet = address_word(w);
    let endow = ids::derived_id(&x.work, 0, 0x1739);
    let care_key = keys::care(&x.work);
    let mut care = typed::get::<Care, _>(&*s, &care_key)?;
    if x.kind == 0 {
        if money::balance(&*s, HolderKind::Address, &wallet, &cur)? < x.amount {
            return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
        }
        care.paid_in = care.paid_in.checked_add(x.amount).ok_or_else(arithmetic)?;
        held_money::hold(s, cx.params, w, &endow, &cur, x.amount)?;
        crate::switch::preview::care(s, &cur, &x.work)?;
        typed::put(s, &care_key, &care)?;
        return Ok(());
    }
    if !authorized || x.role != 1 {
        permitted(s, cx, &work, x, &wallet)?;
    }
    if x.kind == 5 {
        if matches!(x.item, 5 | 6) && work.script_ref == ZERO32 {
            return Err(Fail::field(0x345a, 3));
        }
        care.items |= 1 << (2 * x.item);
    }
    if x.kind == 7 {
        let held = care.holder_mirrors;
        let creators = care.mirrors.checked_sub(held).ok_or_else(arithmetic)?;
        let limit = if cx.params.joint_19() { cx.params.max_mirrors } else { 8 };
        if care.mirrors >= limit || if x.role == 3 { held >= limit / 2 } else { creators >= limit / 2 } {
            return Err(Fail::field(codes::LIMIT, 2));
        }
        care.mirrors += 1;
        if x.role == 3 {
            care.holder_mirrors += 1;
        }
    }
    let receipt = Abi::tagged("6529.NftReceipt.v1").bytes32(&x.work).bytes32(&x.record).hash();
    let count =
        if cx.params.joint_19() { keys::nft_count(3, &receipt, 0) } else { key(0xe108, &[&[3], &receipt, &[0]]) };
    let prior = if x.kind == 9 { counter_value(s, &count)? } else { 0 };
    let seq = if prior != 0 {
        if x.amount == 0 {
            return Err(Fail::field(codes::ALREADY_EXISTS, 6));
        }
        u32::try_from(prior)
            .ok()
            .filter(|v| *v <= care.event_count)
            .ok_or(ExecError::Invariant("receipt past end of log"))?
    } else {
        care.event_count = care.event_count.checked_add(1).ok_or(Fail::field(codes::LIMIT, 1))?;
        care.event_count
    };
    let k = if cx.params.joint_19() {
        keys::nft_cons_event(&x.work, seq)
    } else {
        key(0xe10a, &[&x.work, &seq.to_be_bytes()])
    };
    let row = if prior == 0 { entry(x, p, tau) } else { update_draw(s, cx, x, &k)? };
    if x.amount != 0 {
        check_draw(cx, &mut care, x, held_money::held(&*s, &endow, &cur)?, tau)?;
        held_money::pay_out(s, &endow, &cur, w, x.amount, cx.block.height)?;
        work.provenance_root = event_root(
            &work.provenance_root,
            39,
            tau,
            cx.tx_id,
            &p,
            &x.record,
            (u64::from(x.role) << 32) | u64::from(seq),
            x.amount,
        );
    } else {
        let n = (u64::from(x.kind) << 16) | (u64::from(x.role) << 8) | u64::from(x.item);
        work.provenance_root = event_root(&work.provenance_root, 37, tau, cx.tx_id, &p, &x.record, n, seq.into());
    }
    if x.kind == 9 && prior == 0 {
        store(s, &count, &u64::from(seq).to_be_bytes())?;
        care.families |= 1 << (x.family - 1);
    }
    store(s, &k, &row)?;
    typed::put(s, &care_key, &care)?;
    typed::put(s, &keys::work(&x.work), &work)?;
    Ok(())
}
