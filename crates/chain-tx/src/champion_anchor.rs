//! Post one list of Champion commitments per wallet and UTC minute.
//! A post only records a root. Every reader still verifies its own item.
use crate::{
    ai_channels, ai_payments,
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::{
        Fields,
        Ty::{Bytes, BytesN as B, Uint as U},
        Value,
    },
};

pub const CODE: u16 = 0x1020;
pub const EXPIRY_CHARGE: u64 = 43_500;
pub const COUNT_LIMIT: u32 = 1 << 20;

pub fn enabled(rules: &Rules) -> bool {
    rules.runs(CODE, 1) && ai_payments::extended(rules)
}

pub fn fields() -> Fields {
    vec![
        ("namespace", U(16)),
        ("window", U(32)),
        ("mode", U(8)),
        ("keyIndex", U(16)),
        ("root", B(32)),
        ("leafCount", U(32)),
        ("itemCount", U(64)),
        ("value", U(128)),
        ("listCid", Bytes(64)),
    ]
}

pub struct Anchor<'a> {
    pub minute: u32,
    pub root: B32,
    pub count: u32,
    pub cid: &'a [u8],
}

pub fn parse<'a>(v: &'a Value, h: &TxHeader, rules: &Rules) -> Result<Anchor<'a>, Reject> {
    if !enabled(rules) || h.rule_version != rules.version {
        return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
    }
    if h.key_type != 1 || h.principal != ZERO32 || h.auth_ref != ZERO32 || !ai_channels::is_address_word(&h.key_id) {
        return Err(Reject::new(codes::HEADER_RULE));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    let shape = Reject::new(codes::FIELD_BOUND);
    let [ns, window, mode, index, root, count, items, value, cid] = v.as_struct().ok_or(shape)? else {
        return Err(shape);
    };
    for (field, item, expected) in [(1, ns, 3), (3, mode, 2), (4, index, 65535), (7, items, 0), (8, value, 0)] {
        if item.as_uint() != Some(expected) {
            return Err(Reject::field(codes::FIELD_RULE, field, 0));
        }
    }
    let minute = u32::try_from(window.as_uint().ok_or(shape)?).map_err(|_| shape)?;
    let root = root.as_b32().ok_or(shape)?;
    if root == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    let count = u32::try_from(count.as_uint().ok_or(shape)?).map_err(|_| shape)?;
    if !(1..=COUNT_LIMIT).contains(&count) {
        return Err(Reject::field(codes::FIELD_BOUND, 6, 0));
    }
    let cid = cid.as_bytes().ok_or(shape)?;
    if cid.len() > 64 || (!cid.is_empty() && !crate::ids::is_cid(cid)) {
        return Err(Reject::field(0x0111, 9, 0));
    }
    Ok(Anchor { minute, root, count, cid })
}
