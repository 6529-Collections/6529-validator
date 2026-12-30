//! Common checks before new supply enters circulation. A previously
//! sold issue goes straight to its delivery rule.
use super::*;
use chain_tx::{nft_ops as no, nft_works::seed::Terms};

/// The caller charges the opening test once. The seed input, if any, must
/// also be used for the direct landing check and for the issue commitment.
pub fn script_ready(s: &dyn StateView, w: &B32, a: &Work, c: u8, cl: &NftClass) -> Result<Option<Terms>, Fail> {
    let care = if matches!(a.conservation_tier, no::tier::MUSEUM_GRADE | no::tier::MUSEUM_GRADE_LITE) {
        let care = typed::get::<crate::typed::Care, _>(s, &keys::care(w))?;
        if a.conservation_tier == no::tier::MUSEUM_GRADE && a.script_ref != ZERO32 {
            // Script works must document the reference renders and runtime.
            const DOCUMENTED: u16 = (1 << 10) | (1 << 12);
            ensure(care.items & DOCUMENTED == DOCUMENTED, 0x3422, 1)?;
        }
        Some(care)
    } else {
        None
    };
    let terms = if cl.numbering == 3 {
        let t = nft::works::seed::open(s, a, w, c).map_err(|e| match e {
            Fail::Rule(r) if matches!(r.code, 0x345a | 0x345b) => Fail::field(r.code, 2),
            _ => e,
        })?;
        Some(t)
    } else {
        None
    };
    if let Some(care) = care {
        ensure(a.floor & no::floor::STORAGE_WAIVED != 0 || care.families.count_ones() >= 2, 0x3422, 1)?;
    }
    Ok(terms)
}

/// SERIAL preserves the bound agreed when the class was declared.
/// SEATS follows the current fixed-issue limit plus its live occupancy.
pub fn limited_mint(
    s: &dyn StateView,
    cx: &Cx,
    w: &B32,
    a: &Work,
    c: u8,
    cl: &NftClass,
    quantity: u64,
) -> Result<(), Fail> {
    ensure(
        cl.numbering == no::numbering::AT_MINT
            && cl.start_ms == 0
            && cl.end_ms == 0
            && cl.sale_handler == 0
            && cl.price == 0
            && cl.decision_id == ZERO32
            && cl.units_per_award == 0,
        0x3416,
        2,
    )?;
    let limit = match cl.supply_rule {
        9 => {
            let l = load::<ClassLife>(s, &class_life(w, c))?.ok_or(Fail::field(0x3416, 2))?;
            ensure(l.seats > 0 && cl.per_mint_max == 0, 0x3416, 2)?;
            u64::from(cx.params.max_mint_units)
        }
        10 => {
            ensure(cl.cap == 0 && cl.per_mint_max != 0, 0x3416, 2)?;
            u64::from(cl.per_mint_max)
        }
        _ => return Err(Fail::field(0x3416, 2)),
    };
    ensure(quantity > 0 && quantity <= limit.min(no::MAX_MINT_UNITS), 0x1006, 3)?;
    let minted = add(cl.minted, quantity)?;
    ensure(minted <= no::MAX_QUANTITY && (cl.cap == 0 || minted <= cl.cap), 0x3402, 3)?;
    if a.state_root != ZERO32 {
        ensure(work_flags(s, w, cx.block.time_ms)? & 32 == 0, 0x3412, 1)?;
    }
    Ok(())
}
