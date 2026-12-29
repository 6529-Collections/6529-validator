//! Isolated wallet-pool versions. The caller selects version 2 explicitly.
use super::*;
use crate::nft_ops::{check_collection_create, CollectionCreate, MAX_BANS_CE};

pub const CREATE: u16 = 0x1405;
pub const MARKER: u16 = 0x1749;
pub const WALLET_BOOK: u16 = 0x174a;

pub fn fields(code: u16) -> Option<Fields> {
    match code {
        CREATE => Some(vec![
            ("conservationTier", Uint(8)),
            ("delayDays", Uint(8)),
            ("bans", Set(Box::new(Uint(8)), MAX_BANS_CE)),
            ("metadataCid", Bytes(64)),
            ("walletPool", Uint(8)),
        ]),
        GRANT | END => super::fields(code),
        _ => None,
    }
}

pub fn collection(body: &Value, r: &Rules) -> Result<CollectionCreate, Reject> {
    let v = body.as_struct().filter(|v| v.len() == 5).ok_or_else(malformed)?;
    let c = CollectionCreate::from_fields(&v[..4]).ok_or_else(malformed)?;
    check_collection_create(&c, r)?;
    require(v[4].as_uint() == Some(1), codes::BAD_ENUM, 5)?;
    Ok(c)
}

pub fn action(code: u16, body: &Value) -> Result<Action, Reject> {
    if !matches!(code, GRANT | END) {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    let a = parse_mode(code, body, true)?;
    match &a {
        Action::Grant(item, g) => {
            require(item.serial == 0, codes::FIELD_RULE, 3)?;
            require(g.right == 2, codes::BAD_ENUM, 5)?;
            require(g.mode == 3, codes::FIELD_RULE, 10)?;
        }
        Action::End(item, wallet, _) => {
            require(item.serial == 0, codes::FIELD_RULE, 3)?;
            require(*wallet != ZERO32 && word_address(wallet).is_some(), codes::FIELD_RULE, 4)?;
        }
        _ => return Err(malformed()),
    }
    Ok(a)
}

pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !rules.private_pool()
        || !rules.accepts_op(code, 2)
        || !rules.runs(code, 2)
        || h.rule_version != rules.version
        || !(rules.joint_version() == 19 || (rules.joint_version() == 20 && (code == END || rules.joint_19())))
    {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if h.principal == ZERO32 && code != END {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    if h.key_type != 1 || h.auth_ref != ZERO32 || h.key_id == ZERO32 || word_address(&h.key_id).is_none() {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    if code == CREATE {
        collection(body, rules).map(|_| ())
    } else {
        action(code, body).map(|_| ())
    }
}
