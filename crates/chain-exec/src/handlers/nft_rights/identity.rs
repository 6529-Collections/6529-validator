//! Static class terms. Earlier rules support the original numbered IDENTITY declaration.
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
fn vault_terms() -> Vec<u8> {
    let mut b = encode(0);
    b[4..6].copy_from_slice(&1u16.to_be_bytes());
    b
}
pub(super) fn create_vaultable(s: &mut dyn StateWrite, id: &B32, ci: u8) -> Result<(), Fail> {
    let k = terms(id, ci);
    require(get(s, &k)?.is_none(), 0x1003, 2)?;
    save(s, &k, Some(vault_terms()))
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
        Some(b) if chain_tx::actions::active(r) && (b.len() == 196 || extended(&b)) => Ok(static_mask(&b)?.1),
        Some(b) if super::release_enabled(r) => Ok(super::release::Terms::decode(&b)?.mask),
        Some(b) => decode(&b),
    }
}
// Read every byte before accepting the mask. Class life, limits and
// anchors occupy separate bits alongside the vault permission.
pub(in crate::handlers) fn extended(b: &[u8]) -> bool {
    b.get(4..6).is_some_and(|a| a != [0, 0]) || b.get(147..SIZE).is_some_and(|a| a != [0; 17])
}
pub(in crate::handlers) fn static_mask(b: &[u8]) -> Result<(u16, u8), Fail> {
    if b.len() == 196 {
        let (bits, terms) = super::release::Terms::trial_release(b)?;
        return Ok((bits, terms.mask));
    }
    if b.len() != SIZE || b[6] & !0x3e != 0 {
        return Err(corrupt().into());
    }
    let bits = u16::from_be_bytes([b[4], b[5]]);
    let mut expected = encode(b[6]);
    expected[4..6].copy_from_slice(&bits.to_be_bytes());
    if b[147] == 1 {
        if u128::from_be_bytes(b[148..SIZE].try_into().unwrap()) > chain_econ::SUPPLY_CAP {
            return Err(corrupt().into());
        }
        expected[147..].copy_from_slice(&b[147..]);
    }
    if bits & !0x0f != 0 || (bits == 0 && b[6] == 0 && b[147] == 0) || expected != b {
        return Err(corrupt().into());
    }
    Ok((bits, b[6]))
}

pub(in crate::handlers) fn extend(s: &mut dyn StateWrite, id: &B32, ci: u8, bits: u16, mask: u8) -> Result<(), Fail> {
    let k = terms(id, ci);
    let prior_bytes = get(s, &k)?;
    if prior_bytes.as_ref().is_some_and(|b| b.len() != SIZE) {
        return Err(corrupt().into());
    }
    let (prior, old) = prior_bytes.as_deref().map(static_mask).transpose()?.unwrap_or_default();
    let mut b = prior_bytes.unwrap_or_else(|| encode(0));
    b[6] = old | mask;
    b[4..6].copy_from_slice(&(prior | bits).to_be_bytes());
    if prior | bits == 0 && old | mask == 0 {
        return Ok(());
    }
    static_mask(&b)?;
    save(s, &k, Some(b))
}

/// Read the immutable buyer fee allowance. Some(0) requires the buyer fee
/// to fit entirely under the unit price cap. None leaves only the price test.
pub fn fee_cap(s: &dyn StateView, id: &B32, ci: u8) -> Result<Option<u128>, Fail> {
    let Some(b) = get(s, &terms(id, ci))? else { return Ok(None) };
    static_mask(&b)?;
    Ok((b[147] == 1).then(|| u128::from_be_bytes(b[148..SIZE].try_into().unwrap())))
}

/// Write the opt-in flag once when the CAPPED class is declared. The
/// declaration handler has already checked the price and asset.
pub(in crate::handlers) fn set_fee_cap(s: &mut dyn StateWrite, id: &B32, ci: u8, allowed: u128) -> Result<(), Fail> {
    let k = terms(id, ci);
    let mut b = match get(s, &k)? {
        None => encode(0),
        Some(b) if b.len() == SIZE && b[147] == 0 => {
            static_mask(&b)?;
            b
        }
        Some(_) => return Err(corrupt().into()),
    };
    b[147] = 1;
    b[148..].copy_from_slice(&allowed.to_be_bytes());
    static_mask(&b)?;
    save(s, &k, Some(b))
}

fn numbered_shape(c: &NftClass) -> bool {
    use chain_tx::nft_ops as no;
    c.numbering == no::numbering::AT_MINT
        && c.schedule_steps == 0
        && matches!(c.supply_rule, 1..=4 | 7 | 9 | 10)
        && matches!(c.role, 1..=8 | 10..=18)
}

/// The original binding predicate is also used to authorize releases.
/// Static CAPPED titles share the serial and receipt rules only.
pub(in crate::handlers) fn numbered_trial(c: &NftClass) -> bool {
    use chain_tx::nft_ops as no;
    numbered_shape(c)
        && matches!(c.binding, no::binding::FREE | no::binding::IDENTITY)
        && c.binding_ref == ZERO32
        && c.binding_arg == 0
}

/// Static NF1 pooled IDENTITY. NF4's proposed primary-mark extension
/// (tx-catalog 63255–65) would overlap unplaced quantities on return.
/// Keep the NF1 partition (43243–46) and leave pooled releases closed.
pub(in crate::handlers) fn pooled_trial(c: &NftClass) -> bool {
    use chain_tx::nft_ops as no;
    c.numbering == no::numbering::NONE
        && c.binding == no::binding::IDENTITY
        && c.binding_ref == ZERO32
        && c.binding_arg == 0
        && c.schedule_steps == 0
        && matches!(c.supply_rule, no::supply::FIXED | no::supply::WINDOW | no::supply::DECISION)
}

pub(in crate::handlers) fn capped_trial(c: &NftClass, rules: &chain_tx::rules::Rules) -> bool {
    use chain_tx::{
        beyond::classes::{cap_covers, CAPPED},
        nft_ops as no,
    };
    chain_tx::actions::active(rules)
        && c.binding == CAPPED
        && numbered_shape(c)
        && !matches!(c.role, 11 | 12 | 17 | 18)
        && matches!(c.supply_rule, no::supply::FIXED | no::supply::WINDOW)
        && c.pay_asset == ZERO32
        && c.gift_rule == no::gift::NONE
        && c.gift_fee == 0
        && cap_covers(c.price, c.binding_arg, &c.binding_ref, c.sale_floor, rules.max_amount)
}
pub(in crate::handlers) fn discard(s: &mut dyn StateWrite, id: &B32, count: u8, active: bool) -> Result<(), Fail> {
    for ci in 1..=count {
        let k = terms(id, ci);
        if let Some(b) = get(s, &k)? {
            // A v1 work has no extended draft. Its v2 FREE declaration
            // can set only VAULTABLE, with no other terms or mask.
            if !active || b != vault_terms() {
                decode(&b)?;
            }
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

#[cfg(all(test, feature = "test-clock"))]
#[test]
fn plain_draft_checks_the_exact_vault_flag_only_after_activation() {
    let w = [0x73; 32];
    let k = terms(&w, 1);
    let mut state = crate::handlers::testkit::state();
    create_vaultable(&mut state, &w, 1).unwrap();
    assert!(create_vaultable(&mut state, &w, 1).is_err());
    assert!(discard(&mut state, &w, 1, false).is_err());
    assert!(vault::class_enabled(&state, &w, 1).unwrap());
    discard(&mut state, &w, 1, true).unwrap();
    assert!(get(&state, &k).unwrap().is_none());
    // A rehearsal flag alone is never permission on an active class.
    save(&mut state, &vault::legacy_class_key(&w, 1), Some(header(0xe129))).unwrap();
    assert!(!vault::class_enabled(&state, &w, 1).unwrap());
    let mut mixed = vault_terms();
    mixed[6] = 2;
    save(&mut state, &k, Some(mixed)).unwrap();
    assert!(discard(&mut state, &w, 1, true).is_err());
    assert!(save(&mut state, &k, Some(header(0xe129))).is_err());
    save(&mut state, &k, Some(header(0x1741))).unwrap();
    assert!(vault::class_enabled(&state, &w, 1).is_err());
}

#[cfg(all(test, feature = "test-clock"))]
#[test]
fn trial_static_fee_allowance_is_distinct_from_absence_and_remains_immutable() {
    let w = [4; 32];
    let k = terms(&w, 1);
    for fee in [0, 3, chain_econ::SUPPLY_CAP] {
        let mut s = crate::handlers::testkit::state();
        assert_eq!(fee_cap(&s, &w, 1).unwrap(), None);
        set_fee_cap(&mut s, &w, 1, fee).unwrap();
        let first = get(&s, &k).unwrap().unwrap();
        assert!(extended(&first));
        assert_eq!(static_mask(&first).unwrap(), (0, 0));
        assert_eq!(fee_cap(&s, &w, 1).unwrap(), Some(fee));
        assert!(decode(&first).is_err());
        assert!(super::release::Terms::decode(&first).is_err());
        assert!(set_fee_cap(&mut s, &w, 1, 1).is_err());
        assert_eq!(get(&s, &k).unwrap().unwrap(), first);
        extend(&mut s, &w, 1, 2, 4).unwrap();
        assert_eq!(fee_cap(&s, &w, 1).unwrap(), Some(fee));
        let data = get(&s, &k).unwrap().unwrap();
        assert_eq!(static_mask(&data).unwrap(), (2, 4));
        assert_eq!(&data[147..], &first[147..]);
        for index in [0, 3, 4, 6, 7, 71, 146, 147] {
            let mut bad = data.clone();
            bad[index] ^= 0x80;
            assert!(static_mask(&bad).is_err());
        }
        let mut bad = data;
        bad[147] = 0;
        bad[163] = 1;
        assert!(static_mask(&bad).is_err());
        assert!(static_mask(&first[..163]).is_err());
    }
    let mut s = crate::handlers::testkit::state();
    extend(&mut s, &w, 1, 8, 0).unwrap();
    assert!(set_fee_cap(&mut s, &w, 1, chain_econ::SUPPLY_CAP + 1).is_err());
    assert_eq!(fee_cap(&s, &w, 1).unwrap(), None);
    set_fee_cap(&mut s, &w, 1, 5).unwrap();
    assert_eq!(fee_cap(&s, &w, 1).unwrap(), Some(5));
    assert_eq!(static_mask(&get(&s, &k).unwrap().unwrap()).unwrap(), (8, 0));
}
