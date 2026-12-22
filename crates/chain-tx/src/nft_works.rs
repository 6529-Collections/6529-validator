//! Canonical NFT lifecycle bodies for the isolated preview.
use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::rules::Rules;
use crate::schema::{Fields, Ty, Value};

pub mod blob;
pub mod care;
pub mod claims;
pub mod program;
pub mod seed;
pub const SEED_TERMS_SET: u16 = 0x1435;
pub const SEED_FINALIZE: u16 = 0x1436;
pub use program::nested;
pub const INDIVIDUATE: u16 = 0x143e;
pub const STATE_FIRE: u16 = 0x1431;
pub const MACHINE_SET: u16 = 0x1432;
pub const SCRIPT_SET: u16 = 0x1433;
pub const ATTEST: u16 = 0x143a;
pub const REVOKE: u16 = 0x143b;
pub const ACCEPT: u16 = 0x143c;
pub const CATALOGUE: u16 = 0x143d;
pub const CONSERVE: u16 = 0x1437;
pub const ENDOW_PAY: u16 = 0x1438;
pub const ENDOW_DRAW: u16 = 0x1439;
pub const BLOB_PUT: u16 = 0x1434;
pub const CLASS_CLOSE: u16 = 0x1412;
pub const RECEIPT_REFUSE: u16 = 0x1414;
pub const CONTROL_OFFER: u16 = 0x1416;
pub const CONTROL_ACCEPT: u16 = 0x1417;

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::{BytesN, Set, Uint};
    Some(match code {
        STATE_FIRE | MACHINE_SET | SCRIPT_SET => program::fields(code),
        SEED_TERMS_SET | SEED_FINALIZE => seed::fields(code),
        BLOB_PUT => blob::fields(),
        ATTEST | REVOKE | ACCEPT | CATALOGUE => claims::fields(code),
        CONSERVE | ENDOW_PAY | ENDOW_DRAW => care::fields(code),
        CLASS_CLOSE | INDIVIDUATE => vec![("workId", BytesN(32)), ("classIndex", Uint(8))],
        RECEIPT_REFUSE => vec![("receiptIds", Set(Box::new(BytesN(32)), 16))],
        CONTROL_OFFER => vec![("objectKind", Uint(8)), ("objectId", BytesN(32)), ("newController", BytesN(32))],
        CONTROL_ACCEPT => vec![("objectKind", Uint(8)), ("objectId", BytesN(32))],
        _ => return None,
    })
}

pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    match code {
        STATE_FIRE => Some(86700),
        MACHINE_SET => Some(quotes.machine_max),
        SCRIPT_SET => Some(24700),
        SEED_TERMS_SET => Some(17700),
        SEED_FINALIZE => Some(138300),
        BLOB_PUT => Some(19700),
        ATTEST => Some(497200),
        REVOKE | CATALOGUE => Some(15700),
        ACCEPT => Some(16700),
        CONSERVE => Some(16700),
        ENDOW_PAY => Some(21600),
        ENDOW_DRAW => Some(21200),
        INDIVIDUATE | CLASS_CLOSE | CONTROL_OFFER | CONTROL_ACCEPT => Some(15700),
        RECEIPT_REFUSE => Some(10300 + 16 * 11000),
        _ => None,
    }
}

/// Return uses the sender's reserved holding and counter records.
pub fn state_bytes(code: u16) -> Option<u64> {
    op_work(code).map(|_| match code {
        INDIVIDUATE => 556,
        // Header, key and 64-byte record charge are included in these bounds.
        MACHINE_SET => 2592,
        SCRIPT_SET => 507,
        SEED_TERMS_SET => 308,
        SEED_FINALIZE => 150,
        BLOB_PUT => 3655,
        ATTEST => 1679,
        ACCEPT => 174,
        CATALOGUE => 429,
        CONSERVE => 580,
        // Includes the retirement index on the first deposit.
        ENDOW_PAY => 556,
        ENDOW_DRAW => 564,
        _ => 0,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Terms(seed::Terms),
    Finalize(B32, u8, Vec<u64>),
    Fire(program::Fire),
    Machine(program::Machine),
    Script(program::Script),
    Blob(blob::Chunk),
    Attest(Box<claims::Claim>),
    Revoke(B32, u8),
    Accept(B32, bool, u8, B32),
    Catalogue(B32, u8, B32),
    Care(care::CareAction),
    Individuate(B32, u8),
    Close(B32, u8),
    Refuse(Vec<B32>),
    Control { kind: u8, id: B32, offer: Option<B32> },
}

fn word(v: &Value, f: u32, i: u32) -> Result<B32, Reject> {
    v.as_b32().filter(|x| *x != ZERO32).ok_or(Reject::field(codes::FIELD_RULE, f, i))
}

pub fn action(code: u16, body: &Value) -> Result<Action, Reject> {
    let malformed = Reject::new(codes::MALFORMED);
    let args = body.as_struct().ok_or(malformed)?;
    match (code, args) {
        (STATE_FIRE | MACHINE_SET | SCRIPT_SET, fields) => program::parse(code, fields),
        (ATTEST | REVOKE | ACCEPT | CATALOGUE, fields) => claims::parse(code, fields),
        (CONSERVE | ENDOW_PAY | ENDOW_DRAW, fields) => care::parse(code, fields).map(Action::Care),
        (SEED_TERMS_SET | SEED_FINALIZE, fields) => seed::parse(code, fields),
        (BLOB_PUT, fields) => blob::parse(fields).map(Action::Blob),
        (CLASS_CLOSE | INDIVIDUATE, [id, n]) => {
            Ok((if code == CLASS_CLOSE { Action::Close } else { Action::Individuate })(
                word(id, 1, 0)?,
                n.as_uint().and_then(|x| u8::try_from(x).ok()).filter(|x| *x != 0).ok_or(Reject::field(
                    codes::FIELD_BOUND,
                    2,
                    0,
                ))?,
            ))
        }
        (RECEIPT_REFUSE, [Value::List(list)]) => {
            if !(1..=16).contains(&list.len()) {
                return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
            }
            let mut ids = Vec::with_capacity(list.len());
            for (i, v) in list.iter().enumerate() {
                let id = word(v, 1, i as u32 + 1)?;
                if ids.last().is_some_and(|last| *last >= id) {
                    return Err(Reject::field(codes::UNSORTED_SET, 1, i as u32 + 1));
                }
                ids.push(id);
            }
            Ok(Action::Refuse(ids))
        }
        (CONTROL_OFFER, [kind, id, _]) | (CONTROL_ACCEPT, [kind, id]) => {
            let kind =
                kind.as_uint().filter(|n| (1..=2).contains(n)).ok_or(Reject::field(codes::BAD_ENUM, 1, 0))? as u8;
            Ok(Action::Control { kind, id: word(id, 2, 0)?, offer: args.get(2).map(|v| word(v, 3, 0)).transpose()? })
        }
        _ if fields(code).is_none() => Err(Reject::new(codes::UNKNOWN_OP)),
        _ => Err(malformed),
    }
}

pub fn action_at(code: u16, body: &Value, rules: &Rules) -> Result<Action, Reject> {
    if rules.joint_19() {
        let a = body.as_struct().ok_or(Reject::new(codes::MALFORMED))?;
        match code {
            STATE_FIRE | MACHINE_SET | SCRIPT_SET => {
                return program::parse_at(
                    code,
                    a,
                    rules.max_script_deps.into(),
                    rules.max_machine_states.into(),
                    rules.max_machine_transitions.into(),
                )
            }
            ATTEST | REVOKE | ACCEPT | CATALOGUE => {
                return claims::parse_at(code, a, rules.max_attest_body_bytes.into())
            }
            _ => {}
        }
    }
    action(code, body)
}

pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if code == BLOB_PUT && rules.joint_19() {
        blob::parse_at(body, rules)?;
    } else {
        action_at(code, body, rules)?;
    }
    if !crate::devnet::wallet_entry(code, h, rules) {
        return Err(Reject::new(codes::KEY_TYPE_NOT_ALLOWED));
    }
    if (h.principal == ZERO32) != (code == RECEIPT_REFUSE) {
        return Err(Reject::header(codes::HEADER_RULE, 2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nft_works_checks_sets_and_historical_ids() {
        let id = Value::b32(&[2; 32]);
        let batch = |v| Value::Struct(vec![Value::List(v)]);
        assert_eq!(
            action(RECEIPT_REFUSE, &batch(vec![id.clone(), id.clone()])),
            Err(Reject::field(codes::UNSORTED_SET, 1, 2))
        );
        assert_eq!(action(RECEIPT_REFUSE, &batch(vec![id.clone(); 17])), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
        assert!(fields(0x140f).is_none());
        assert_eq!(
            action(CLASS_CLOSE, &Value::Struct(vec![id.clone(), Value::Uint(256)])),
            Err(Reject::field(codes::FIELD_BOUND, 2, 0))
        );
        assert_eq!(
            action(CONTROL_OFFER, &Value::Struct(vec![Value::Uint(2), id.clone(), Value::b32(&ZERO32)])),
            Err(Reject::field(codes::FIELD_RULE, 3, 0))
        );
    }
}
