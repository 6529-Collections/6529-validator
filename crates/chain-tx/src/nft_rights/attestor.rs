//! The isolated NF6 LIST entry. The wire set can hold 32 principals,
//! but the current rules set a smaller limit on a submitted list.
use super::{bounded, malformed, nz, ordered, require, uint, SET};
use crate::{
    codes::{self, Reject},
    hash::{word_address, B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::Value,
};

pub fn check(body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    checked_members(body, h, rules).map(|_| ())
}

/// Step 6 checks lengths and nonzero members before testing the threshold.
/// The decoder already checked the CE set order at step 1.
pub fn checked_members(body: &Value, h: &TxHeader, rules: &Rules) -> Result<(u8, Vec<B32>), Reject> {
    if !rules.private_set() || !rules.runs(SET, 1) || !(1..=32).contains(&rules.max_set_members) {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    if h.is_session_key() {
        return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
    }
    if h.rule_version != rules.version
        || h.key_type != 1
        || h.auth_ref != ZERO32
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
    {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    let fields = body.as_struct().filter(|v| v.len() == 3).ok_or_else(malformed)?;
    let list = bounded(&fields[1], 1, usize::from(rules.max_set_members))?;
    let mut members = Vec::with_capacity(list.len());
    for (i, value) in list.iter().enumerate() {
        ordered(&mut members, nz(value, 2)?, i, 0x010c)?;
    }
    let threshold: u8 = uint(&fields[0])?;
    require((1..=members.len()).contains(&usize::from(threshold)), 0x0109, 1)?;
    require(fields[2].as_bytes().ok_or_else(malformed)?.is_empty(), 0x0111, 3)?;
    Ok((threshold, members))
}
