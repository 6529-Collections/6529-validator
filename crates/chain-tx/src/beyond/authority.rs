//! The authority carried by a signed NFT operation. All parties commit to
//! the same canonical operation bytes, with the authority itself empty.
use crate::{
    codes::{self, Reject},
    envelope::domain_separator,
    hash::{keccak256, keccak256_parts, Abi, B32, ZERO32},
    schema::{extended_work_registry, Fields, Ty, Value},
};

pub mod office;
mod work;
pub use work::{check_work, decode_work, work_fields, Declaration, PartyIn};

pub fn nested() -> Vec<(&'static str, Fields)> {
    use Ty::{BytesN, List, Struct, Uint};
    let mut fields = vec![
        // The existing NFT approval format splits the 65-byte signature
        // into r, s and v. These fields add no length or padding on the wire.
        ("NftApproval", vec![("member", Uint(8)), ("r", BytesN(32)), ("s", BytesN(32)), ("v", Uint(8))]),
        (
            "NftAuth",
            vec![
                ("kind", Uint(8)),
                ("time", Uint(64)),
                ("item", BytesN(32)),
                ("nonce", Uint(64)),
                ("validUntilMs", Uint(64)),
                ("approvals", List(Box::new(Struct("NftApproval")), 32)),
            ],
        ),
    ];
    fields.extend(work::types());
    fields
}

/// The proposed body version that carries each approval.
pub fn version(code: u16) -> u16 {
    crate::beyond::VERSIONS.iter().find_map(|&(op, v)| (op == code).then_some(v)).unwrap_or(1)
}

pub fn empty() -> Value {
    Value::Struct(vec![
        Value::Uint(0),
        Value::Uint(0),
        Value::b32(&ZERO32),
        Value::Uint(0),
        Value::Uint(0),
        Value::List(Vec::new()),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub kind: u8,
    pub time: u64,
    pub item: B32,
    pub nonce: u64,
    pub valid_until_ms: u64,
    pub approvals: Vec<(u8, [u8; 65])>,
}

fn number<T: TryFrom<u128>>(v: &Value) -> Option<T> {
    v.as_uint()?.try_into().ok()
}

fn approval(v: &Value) -> Option<(u8, [u8; 65])> {
    let [index, r, s, v] = v.as_struct()? else { return None };
    let mut sig = [0; 65];
    sig[..32].copy_from_slice(&r.as_b32()?);
    sig[32..64].copy_from_slice(&s.as_b32()?);
    sig[64] = number(v)?;
    Some((number(index)?, sig))
}

pub fn parse(a: &Value, field: u32) -> Result<Auth, Reject> {
    let bad = || Reject::field(codes::FIELD_RULE, field, 0);
    let bound = || Reject::field(codes::FIELD_BOUND, field, 0);
    let [kind, time, item, nonce, until, list] = a.as_struct().ok_or_else(bad)? else { return Err(bad()) };
    let kind = number::<u8>(kind).ok_or_else(bound)?;
    // Jury authority stays closed until a final ruling can bind the act.
    if !matches!(kind, 0 | 2 | 3 | 5 | 9) {
        return Err(Reject::field(codes::BAD_ENUM, field, 0));
    }
    let time = number::<u64>(time).ok_or_else(bound)?;
    let item = item.as_b32().ok_or_else(bound)?;
    let nonce = number::<u64>(nonce).ok_or_else(bound)?;
    let valid_until_ms = number::<u64>(until).ok_or_else(bound)?;
    let list = list.as_list().ok_or_else(bad)?;
    if list.len() > 32 {
        return Err(bound());
    }
    let spent = matches!(kind, 2 | 3 | 5);
    if (!matches!(kind, 3 | 9) && time != 0)
        || (!matches!(kind, 3 | 5) && item != ZERO32)
        || (!spent && nonce != 0)
        || (spent != (valid_until_ms != 0))
        || (kind != 2 && !list.is_empty())
    {
        return Err(bad());
    }
    let mut approvals = Vec::with_capacity(list.len());
    let mut prev = None;
    for entry in list {
        let (index, signature) = approval(entry).ok_or_else(bound)?;
        if prev.is_some_and(|x| x >= index) {
            return Err(bad());
        }
        prev = Some(index);
        approvals.push((index, signature));
    }
    Ok(Auth { kind, time, item, nonce, valid_until_ms, approvals })
}

pub fn check_auth(a: &Value, field: u32) -> Result<(), Reject> {
    parse(a, field).map(|_| ())
}

pub fn from_body(body: &Value, field: u32) -> Result<Auth, Reject> {
    let a = body
        .as_struct()
        .and_then(|v| v.get(field.checked_sub(1)? as usize))
        .ok_or_else(|| Reject::field(codes::FIELD_RULE, field, 0))?;
    parse(a, field)
}

/// The act that a set, decision or ballot approves. The caller supplies the
/// authority field number from the operation schema, counting from one.
pub fn act_hash(work: &B32, code: u16, version: u16, power: u8, body: &Value, field: u32) -> Result<B32, Reject> {
    let reg = extended_work_registry();
    let primary = reg.primary_type(code, version).ok_or_else(|| Reject::new(codes::UNKNOWN_OP))?;
    let err = || Reject::field(codes::FIELD_RULE, field, 0);
    let Some([_, (_, ty @ Ty::Struct(name))]) = reg.fields(primary).map(Vec::as_slice) else { return Err(err()) };
    let index = field.checked_sub(1).ok_or_else(err)? as usize;
    if !matches!(reg.fields(name).and_then(|v| v.get(index)), Some((_, Ty::Struct("NftAuth")))) {
        return Err(err());
    }
    let auth = from_body(body, field)?;
    let mut fields = body.as_struct().ok_or_else(err)?.to_vec();
    fields[index] = empty();
    let payload = reg.encode_vec(ty, &Value::Struct(fields)).map_err(|_| err())?;
    Ok(Abi::tagged("6529.NftAct.v1")
        .bytes32(work)
        .uint(code.into())
        .uint(version.into())
        .uint(power.into())
        .bytes32(&keccak256(&payload))
        .uint(auth.nonce.into())
        .uint(auth.valid_until_ms.into())
        .hash())
}

/// EIP-712 message signed by each member of an attestor set for this act.
pub fn set_digest(network: &B32, set: &B32, work: &B32, act: &B32, until: u64) -> B32 {
    let message =
        Abi::tagged("NftSetAct(bytes32 setId,uint8 act,bytes32 subject,bytes32 payloadHash,uint64 validUntilMs)")
            .bytes32(set)
            .uint(5)
            .bytes32(work)
            .bytes32(act)
            .uint(until.into())
            .hash();
    keccak256_parts(&[&[0x19, 1], &domain_separator(network), &message])
}

#[cfg(test)]
mod tests;
