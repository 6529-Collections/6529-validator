//! Cross-work recipes with bounded burns, basis carry and direct issue.
use super::*;
use crate::handlers::beyond::{
    authority,
    court::{checked_leave, Leave},
    fund, roles,
};
use chain_tx::nft_ops as no;
const RECIPE: u16 = 0xe12a;

fn recipe_key(work: &B32, index: u8, family: u16) -> Vec<u8> {
    let mut k = key(family, work);
    k.push(index);
    k
}
fn encode(r: &Recipe, family: u16) -> Vec<u8> {
    let mut b = header(family);
    b.extend((r.inputs.len() as u32).to_be_bytes());
    for (item, q) in &r.inputs {
        b.push(if item.serial == 0 { 1 } else { 2 });
        b.extend(item.work);
        b.push(item.class);
        b.extend(item.serial.to_be_bytes());
        b.extend(q.to_be_bytes());
    }
    b.extend((r.outputs.len() as u32).to_be_bytes());
    for (c, q) in &r.outputs {
        b.push(*c);
        b.extend(q.to_be_bytes())
    }
    for t in [r.start, r.end, r.max, r.runs] {
        b.extend(t.to_be_bytes())
    }
    b.extend((r.shares.len() as u32).to_be_bytes());
    for v in &r.shares {
        b.extend(v.to_be_bytes())
    }
    b
}
fn decode(b: &[u8], family: u16) -> Result<Recipe, u16> {
    let mut r = read(b, family)?;
    let n = r.u32()?;
    if !(1..=8).contains(&n) {
        return Err(1);
    }
    let mut inputs = vec![];
    for _ in 0..n {
        let kind = r.u8()?;
        let item = Item { work: r.b32()?, class: r.u8()?, serial: r.u64()? };
        if kind != if item.serial == 0 { 1 } else { 2 } {
            return Err(1);
        }
        inputs.push((item, r.u64()?));
    }
    let n = r.u32()?;
    if !(1..=4).contains(&n) {
        return Err(1);
    }
    let mut outputs = vec![];
    for _ in 0..n {
        outputs.push((r.u8()?, r.u64()?))
    }
    let (start, end, max, runs) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
    let m = r.u32()?;
    if m != 0 && m != n {
        return Err(1);
    }
    let mut shares = vec![];
    for _ in 0..m {
        shares.push(r.u16()?)
    }
    r.finish()?;
    Ok(Recipe { inputs, outputs, start, end, max, runs, shares })
}
fn line_error(err: Fail, paired: bool, field: u32, pos: usize) -> Fail {
    match err {
        Fail::Rule(r) if paired && matches!(r.code, 0x1002 | 0x3410 | 0x3411 | 0x341d | 0x3405) => {
            Fail::Rule(chain_tx::codes::Reject::field(r.code, field, pos as u32 + 1))
        }
        other => other,
    }
}
fn power(s: &dyn StateView, cx: &Cx<'_>, id: &B32, w: &Work, claim: bool) -> Result<(), Fail> {
    if chain_tx::actions::active(cx.params) {
        // A run needs a power still in force, not a second act by its holder.
        authority::in_force(s, cx, id, no::power::MINT)?;
        if !claim {
            return Ok(());
        }
    }
    let cov: crate::typed::Covenant = typed::get(s, &keys::covenant(id))?;
    let coll = if w.collection_id == ZERO32 {
        None
    } else {
        Some(typed::get_present::<crate::typed::Collection, _>(
            s,
            &keys::collection(&w.collection_id),
            "missing collection",
        )?)
    };
    let p = nft::in_force(&cov, coll.as_ref(), no::power::MINT, cx.block.time_ms).ok_or(Fail::field(0x3412, 1))?;
    if claim {
        require(crate::heirs::acts_for(s, cx.params, &cx.header.principal, &nft::holder_principal(p, w))?, 0x3412, 1)?
    }
    Ok(())
}
fn class(s: &dyn StateView, work: &B32, c: u8) -> Result<NftClass, Fail> {
    let k = keys::nft_class(work, c);
    require(records::exists(s, &k)?, 0x1002, 2)?;
    Ok(typed::get(s, &k)?)
}
fn output(s: &dyn StateView, id: &B32, c: u8) -> Result<NftClass, Fail> {
    let x = class(s, id, c)?;
    require(x.supply_rule == 8 && x.sale_handler == 8 && x.variation == 1 && matches!(x.numbering, 1 | 2), 0x341d, 3)?;
    // Until takeCheck, original seals and high-price lots are hooked, no such outputs.
    require(
        x.role != no::role::ORIGINAL
            && x.binding == binding::FREE
            && x.schedule_steps == 0
            && x.resale.base != no::resale_base::NEW_HIGH,
        0x341d,
        3,
    )?;
    Ok(x)
}
pub(super) fn composition_allowed(s: &dyn StateView, cx: &Cx<'_>, id: &B32) -> Result<(), Fail> {
    if chain_tx::actions::active(cx.params) {
        cx.meter.add(1_000)?;
        require(authority::terms(s, id)?.features & (1 << 8) != 0, 0x3801, 1)?;
    }
    Ok(())
}
pub(super) fn declare(s: &mut dyn StateWrite, cx: &Cx<'_>, who: B32, id: B32, r: Recipe) -> Result<(), Fail> {
    let mut w = open_work(s, cx, &id)?;
    composition_allowed(s, cx, &id)?;
    power(s, cx, &id, &w, true)?;
    let paired = composition_profile(&cx.params.rules);
    let family = if paired { 0x1746 } else { RECIPE };
    let slots_family = if paired { 0x1745 } else { SLOTS };
    let (bps, count) = composition_info(s, &id, slots_family)?;
    let cap = if paired { cx.params.rules.max_recipes_per_work } else { 16 };
    require(count < cap, 0x1006, 1)?;
    let price = cx.params.prices().read();
    let mut numbered = 0u128;
    for (i, (c, q)) in r.outputs.iter().enumerate() {
        if paired {
            cx.meter.add(1_000 + price)?;
        }
        if output(s, &id, *c).map_err(|e| line_error(e, paired, 3, i))?.numbering == 2 {
            numbered += u128::from(*q)
        }
    }
    require(numbered <= 16 && numbered <= u128::from(cx.params.max_mint_units), 0x1006, 3)?;
    let mut burned = 0u128;
    for (i, (item, q)) in r.inputs.iter().enumerate() {
        if paired {
            cx.meter.add(2 * (1_000 + price))?;
        } else {
            indexed(item.work != id, 0x3485, i)?;
        }
        open_work(s, cx, &item.work).map_err(|e| line_error(e, paired, 2, i))?;
        let x = class(s, &item.work, item.class).map_err(|e| line_error(e, paired, 2, i))?;
        indexed(matches!(x.numbering, 1 | 2) && (item.serial == 0 || x.numbering != 1), 0x341a, i)?;
        if x.numbering != 1 {
            burned += u128::from(*q)
        }
    }
    require(burned <= 16, 0x1006, 2)?;
    require(r.end == 0 || cx.block.time_ms < r.end, 0x3484, 5)?;
    if paired {
        for (i, (item, _)) in r.inputs.iter().enumerate() {
            indexed(item.work != id, 0x3485, i)?;
        }
    }
    if r.shares.iter().any(|x| *x > 0) {
        require(w.creators.len() == 1 && crate::heirs::acts_for(s, cx.params, &who, &w.creators[0])?, 0x3483, 7)?;
    }
    let k = key(slots_family, &id);
    let mut slots = get(s, &k)?.unwrap_or_else(|| {
        let mut b = header(slots_family);
        b.extend([0; 7]);
        b
    });
    let index = count + 1;
    slots[6] = index;
    let rk = recipe_key(&id, index, family);
    if get(s, &rk)?.is_some() {
        return Err(corrupt().into());
    }
    w.provenance_root =
        nft::event_root(&w.provenance_root, 61, cx.block.time_ms, cx.tx_id, &who, &ZERO32, index.into(), bps.into());
    typed::put(s, &keys::work(&id), &w)?;
    save(s, &k, Some(slots))?;
    save(s, &rk, Some(encode(&r, family)))
}
fn home(cx: &Cx<'_>, c: &NftClass) -> B32 {
    if c.pay_asset == ZERO32 {
        cx.params.currency_asset
    } else {
        c.pay_asset
    }
}
fn arithmetic() -> Fail {
    Fail::field(0x1008, 2)
}
pub(super) fn run(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    who: B32,
    id: B32,
    index: u8,
    serials: Vec<u64>,
) -> Result<(), Fail> {
    let family = if composition_profile(&cx.params.rules) { 0x1746 } else { RECIPE };
    let k = recipe_key(&id, index, family);
    let mut r = decode(&get(s, &k)?.ok_or(Fail::field(0x1002, 2))?, family).map_err(|_| corrupt())?;
    let t = cx.block.time_ms;
    let paired = composition_profile(&cx.params.rules);
    let price = cx.params.prices().read();
    let add = |v| if paired { cx.meter.add(v) } else { Ok(()) };
    let mut w = open_work(s, cx, &id)?;
    require((r.end == 0 || r.start <= t && t < r.end) && (r.max == 0 || r.runs < r.max), 0x3484, 2)?;
    power(s, cx, &id, &w, false)?;
    let mut o = chain_state::state::Overlay::new(&*s);
    let mut outputs = vec![];
    for (i, (c, q)) in r.outputs.iter().enumerate() {
        add(3_000 + 3 * price)?;
        pot::fold(&mut o, cx, &id, *c)?;
        let x = output(&o, &id, *c).map_err(|e| line_error(e, paired, 2, i))?;
        indexed(x.closes_ms == 0 || t < x.closes_ms, 0x3414, i)?;
        let after = x.minted.checked_add(*q).ok_or_else(arithmetic)?;
        indexed(after <= no::MAX_QUANTITY && (x.cap == 0 || after <= x.cap), 0x3402, i)?;
        if chain_tx::actions::active(cx.params) {
            roles::checked_issue(&o, cx, &id, *c, *q, t, false)?;
            fund::check_ordinary(&o, cx, &id, *c, chain_tx::ops::code::NFT_MINT)?;
            fund::limit_ordinary(&mut o, cx, &id, *c, None, Some(&who), *q)?;
        }
        outputs.push(x);
    }
    add(3_000)?;
    require(w.conservation_tier == 3, 0x3422, 1)?;
    let mut rest = serials.as_slice();
    let mut bases = Vec::<(B32, u128)>::new();
    for (pos, (item, q)) in r.inputs.iter().enumerate() {
        add(4_000 + 3 * price)?;
        let source = open_work(&o, cx, &item.work).map_err(|e| line_error(e, paired, 2, pos))?;
        add((1_000 + price) * (1 + u64::from(source.collection_id != ZERO32)))?;
        let x = class(&o, &item.work, item.class)?;
        let asset = home(cx, &x);
        let burn = |serial, quantity| no::NftBurn { work_id: item.work, class_index: item.class, serial, quantity };
        if x.numbering == 1 {
            let h: Holding = typed::get(&o, &keys::holding(&item.work, item.class, &who))?;
            require(x.resale.base != no::resale_base::NEW_HIGH && h.lots.is_empty(), 0x010a, 2)?;
            if chain_tx::actions::active(cx.params) {
                checked_leave(&o, cx, &item.work, item.class, 0, &who, *q, t, Leave::Deposit)?;
            }
            bases.push((asset, h.avg_basis.checked_mul((*q).into()).ok_or_else(arithmetic)?));
            nft::burn_recipe(&mut o, cx, &burn(0, *q)).map_err(|e| line_error(e, paired, 2, pos))?;
        } else {
            let values = if item.serial != 0 {
                std::slice::from_ref(&item.serial)
            } else {
                let (front, tail) = rest.split_at_checked(*q as usize).ok_or(Fail::field(0x3483, 3))?;
                rest = tail;
                front
            };
            require(values.windows(2).all(|p| p[0] < p[1]), 0x3483, 3)?;
            let start = if item.serial == 0 { serials.len() - rest.len() - values.len() } else { 0 };
            for (j, serial) in values.iter().enumerate() {
                // Numbered BURN prices one of the six reads itself. Reserve
                // source Class, Work, Holding, Owned counters and Unit again.
                add(1_000 + 5 * price)?;
                let (field, index) = if item.serial == 0 { (3, start + j) } else { (2, pos) };
                let check = |ok: bool, err: u16| -> Result<(), Fail> {
                    if !ok {
                        return Err(Fail::Rule(chain_tx::codes::Reject::field(err, field, index as u32 + 1)));
                    }
                    Ok(())
                };
                let uk = keys::unit(&item.work, item.class, *serial);
                if paired {
                    check(records::exists(&o, &uk)?, 0x1002)?;
                } else {
                    require(records::exists(&o, &uk)?, 0x1002, 3)?;
                }
                let u: Unit = typed::get(&o, &uk)?;
                if paired {
                    check(
                        u.status == Unit::HELD && u.holder == who && locks::title_flags(cx, &u) & Unit::LOCKS == 0,
                        0x341a,
                    )?;
                    check(u.seed_state != 1, 0x345d)?;
                    check(u.vault_hash == ZERO32, 0x3481)?;
                    if chain_tx::actions::active(cx.params) {
                        checked_leave(&o, cx, &item.work, item.class, *serial, &who, 1, t, Leave::Deposit)?;
                    }
                } else {
                    require(u.seed_state != 1, 0x345d, 3)?;
                }
                bases.push((asset, u.basis));
                nft::burn_recipe(&mut o, cx, &burn(*serial, 1))?;
            }
        }
    }
    require(rest.is_empty(), 0x3483, 3)?;
    r.runs = r.runs.checked_add(1).ok_or_else(arithmetic)?;
    let (primary, alias) = nft::creator_side(&o, &who, &w, cx.params.heirs)?;
    add((1 + alias) * price)?;
    let ran = |root: &B32| nft::event_root(root, 60, t, cx.tx_id, &who, &ZERO32, index.into(), r.runs.into());
    for (i, ((c, q), mut x)) in r.outputs.iter().copied().zip(outputs).enumerate() {
        let asset = home(cx, &x);
        let share = r.shares.get(i).copied().unwrap_or(0);
        let total = bases
            .iter()
            .filter(|(a, _)| *a == asset)
            .try_fold(0u128, |sum, (_, b)| sum.checked_add(*b))
            .ok_or_else(arithmetic)?;
        let carried = chain_econ::arith::mul_div(total, share.into(), 10000).ok_or_else(arithmetic)?;
        let basis = (carried / u128::from(q)).min(21_000_000_000_000_000_000_000_000_000);
        add((1_000 + price) * (1 + u64::from(w.collection_id != ZERO32)))?;
        let mut h = nft::Holder::read(&o, &id, c, &w, &who)?;
        h.acquire(q, t, basis)?;
        let mint = |root: &B32, amount| {
            nft::event_root(root, nft::event::MINTED, t, cx.tx_id, &who, &ZERO32, nft::class_quantity(c, amount), 0)
        };
        if x.numbering == 1 {
            if primary {
                h.holding.primary_qty += q
            }
            w.provenance_root = mint(&w.provenance_root, q);
        } else {
            for serial in x.minted + 1..=x.minted + q {
                add(1_000 + cx.params.prices().absent())?;
                let uk = keys::unit(&id, c, serial);
                if records::exists(&o, &uk)? {
                    return Err(corrupt().into());
                }
                let unit = Unit {
                    holder: who,
                    status: Unit::HELD,
                    acquired_ms: t,
                    holder_count: 1,
                    basis,
                    high_price: basis,
                    flags: if primary { Unit::PRIMARY_PENDING } else { 0 },
                    history_root: ran(&mint(&ZERO32, 1)),
                    ..Default::default()
                };
                typed::put(&mut o, &uk, &unit)?;
            }
        }
        h.write_class(&mut o, &id, c, &w, &x)?;
        x.minted += q;
        typed::put(&mut o, &keys::nft_class(&id, c), &x)?;
        if chain_tx::actions::active(cx.params) {
            let first = if x.numbering == 1 { 0 } else { x.minted - q + 1 };
            roles::noted_issue(&mut o, cx, &id, c, q, first, t, false)?;
        }
    }
    w.provenance_root = ran(&w.provenance_root);
    typed::put(&mut o, &keys::work(&id), &w)?;
    save(&mut o, &k, Some(encode(&r, family)))?;
    for (k, v) in o.into_diff() {
        save(s, &k, v)?
    }
    Ok(())
}
