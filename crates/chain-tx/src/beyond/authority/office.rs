//! Keep the signed NF1 and NF3 fields in order. Only the final authority
//! field is cleared when computing the act a set or ballot can authorize.
use crate::{
    codes::{self, Reject},
    content_ops::{self, object_kind, ContentSet, Open, PowerRenounce},
    header::TxHeader,
    nft_works::{self, care::CareAction, CONSERVE},
    ops::{
        code::{CONTENT_SET, POWER_RENOUNCE},
        Op,
    },
    rules::Rules,
    schema::{Fields, Ty, Value},
    work::{self, nft},
};

pub fn fields(code: u16) -> Option<Fields> {
    let mut fields = match code {
        POWER_RENOUNCE => crate::schema::registry().fields("PowerRenounceBody")?.clone(),
        CONTENT_SET => crate::schema::registry().fields("ContentSetBody")?.clone(),
        CONSERVE => nft_works::fields(code)?,
        _ => return None,
    };
    fields.push(("auth", Ty::Struct("NftAuth")));
    Some(fields)
}

pub fn bounds(code: u16) -> Option<(u64, u64)> {
    // 1b09 has a 66-byte key, 46 bytes of CE and the 64-byte record charge.
    const SPENT: u64 = 176;
    Some(match code {
        POWER_RENOUNCE => (work::content_op_work(code)?, nft::STANDING_BYTES + SPENT),
        CONTENT_SET => (work::content_op_work(code)?, nft::CONTENT_VERSION_BYTES + 64 + nft::CARE_BYTES + SPENT),
        CONSERVE => (nft_works::op_work(code)?, nft_works::state_bytes(code)? + SPENT),
        _ => return None,
    })
}

pub enum Action {
    Renounce(PowerRenounce),
    Set(ContentSet),
    Conserve(CareAction),
}

pub fn parse(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<Action, Reject> {
    if !crate::actions::active(r) || !r.accepts_op(code, 2) {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    let malformed = Reject::new(codes::MALFORMED);
    let (auth, f) = body.as_struct().and_then(|v| v.split_last()).ok_or(malformed)?;
    let (action, field) = match (code, f.len()) {
        (POWER_RENOUNCE, 4) => {
            let o = PowerRenounce::from_fields(f).ok_or(malformed)?;
            let trial = Open { object_kinds: &[object_kind::WORK], ..Open::WHOLE };
            content_ops::check_power_renounce_in(&o, &trial)?;
            (Action::Renounce(o), 5)
        }
        (CONTENT_SET, 6) => {
            let o = ContentSet::from_fields(f).ok_or(malformed)?;
            content_ops::check_content_set(&o, r)?;
            (Action::Set(o), 7)
        }
        (CONSERVE, 12) => {
            let original = Value::Struct(f.to_vec());
            nft_works::check(code, &original, h, r)?;
            (Action::Conserve(nft_works::care::parse(code, f)?), 13)
        }
        _ => return Err(malformed),
    };
    super::check_auth(auth, field)?;
    Ok(action)
}

pub fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    parse(code, body, h, r).map(|_| ())
}

pub fn admission_extra(code: u16, v: &Value, rules: &Rules) -> Option<u64> {
    let (_, f) = v.as_struct()?.split_last()?;
    let original = match code {
        POWER_RENOUNCE => Op::PowerRenounce(PowerRenounce::from_fields(f)?),
        CONTENT_SET => Op::ContentSet(ContentSet::from_fields(f)?),
        CONSERVE => return Some(0),
        _ => return None,
    };
    Some(nft::admission_extra(&original, rules))
}
