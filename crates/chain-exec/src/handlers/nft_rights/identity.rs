//! Static, numbered IDENTITY declarations. No mutable schedule, vault, sale or binding release.
use super::*;
const TERMS: u16 = 0x1741;
// Header + compose + noGrant + empty steps + birth + release + empty parents + fee cap.
const SIZE: usize = 4 + 2 + 1 + 4 + 42 + 90 + 4 + 17;
fn terms(id: &B32, ci: u8) -> Vec<u8> {
    let mut k = key(TERMS, id);
    k.push(ci);
    k
}
fn encode(mask: u8) -> Vec<u8> {
    let mut b = header(TERMS);
    b.resize(SIZE, 0);
    b[6] = mask;
    b
}
pub(super) fn create(s: &mut dyn StateWrite, id: &B32, ci: u8, mask: u8) -> Result<(), Fail> {
    let k = terms(id, ci);
    if mask & !0x3e != 0 || get(s, &k)?.is_some() {
        return Err(corrupt().into());
    }
    if mask != 0 {
        save(s, &k, Some(encode(mask)))?;
    }
    Ok(())
}
fn decode(b: &[u8]) -> Result<u8, Fail> {
    let mask = *b.get(6).ok_or_else(corrupt)?;
    if mask == 0 || mask & !0x3e != 0 || encode(mask) != b {
        return Err(corrupt().into());
    }
    Ok(mask)
}
/// Read the immutable restriction at the same root as the class. Never accept a partial or foreign record.
pub fn no_grant(s: &dyn StateView, r: &chain_tx::rules::Rules, id: &B32, ci: u8) -> Result<u8, Fail> {
    require(r.private_identity_class(), chain_tx::codes::UNKNOWN_VERSION, 0)?;
    match get(s, &terms(id, ci))? {
        None => Ok(0),
        Some(b) if super::release_enabled(r) => Ok(super::release::Terms::decode(&b)?.mask),
        Some(b) => decode(&b),
    }
}
pub(in crate::handlers) fn discard(s: &mut dyn StateWrite, id: &B32, count: u8) -> Result<(), Fail> {
    for ci in 1..=count {
        let k = terms(id, ci);
        if let Some(b) = get(s, &k)? {
            decode(&b)?;
            save(s, &k, None)?;
        }
    }
    Ok(())
}
pub(in crate::handlers) fn numbered(c: &NftClass) -> bool {
    use chain_tx::nft_ops as no;
    c.binding == no::binding::IDENTITY
        && c.schedule_steps == 0
        && c.numbering == no::numbering::AT_MINT
        && c.role == no::role::EDITION
        && c.variation == no::variation::IDENTICAL
        && c.supply_rule == no::supply::FIXED
        && c.sale_handler == no::sale::NONE
        && c.gift_rule == no::gift::FREE
}
