//! Test clock schemas for AI audits. The two reserved codes have no dispatch.
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};

pub const REGISTER: u16 = 0x1037;
pub const RETIRE: u16 = 0x1038;
pub const CHALLENGE: u16 = 0x1030;
pub const RESPONSE: u16 = 0x1031;
pub const VERDICT: u16 = 0x1032;
pub const APPEAL: u16 = 0x1033;
pub const JOIN: u16 = 0x1035;
pub const UPDATE: u16 = 0x1036;

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::*;
    let models = List(Box::new(BytesN(32)), 32);
    Some(match code {
        REGISTER => vec![
            ("modelId", BytesN(32)),
            ("commitIndex", Uint(16)),
            ("commitmentId", BytesN(32)),
            ("publicDirCid", Bytes(64)),
        ],
        RETIRE => vec![("commitIndex", Uint(16))],
        CHALLENGE => {
            vec![("subject", Uint(8)), ("receipt", Bytes(2048)), ("receiptSig", Bytes(64)), ("commitRef", BytesN(32))]
        }
        RESPONSE => vec![("items", List(Box::new(Struct("AiResponseItem")), 20))],
        VERDICT => vec![("items", List(Box::new(Struct("AiVerdictItem")), 2))],
        APPEAL => vec![("auditId", BytesN(32))],
        JOIN => vec![("verifyKey", BytesN(32)), ("bond", Uint(128)), ("models", models)],
        UPDATE => vec![("models", models), ("exit", Uint(8))],
        _ => return None,
    })
}

pub fn nested() -> Vec<(&'static str, Fields)> {
    use Ty::*;
    vec![
        (
            "AiResponseItem",
            vec![
                ("auditId", BytesN(32)),
                ("proofKind", Uint(16)),
                ("commitIndex", Uint(16)),
                ("proofHash", BytesN(32)),
                ("proofCid", Bytes(37)),
                // Proof responses have an empty path. Inclusion needs a live anchor rule.
                ("inclusion", Bytes(0)),
            ],
        ),
        (
            "AiVerdictItem",
            vec![
                ("auditId", BytesN(32)),
                ("round", Uint(8)),
                ("verdicts", List(Box::new(Uint(8)), 21)),
                ("memberBits", Uint(32)),
                ("signatures", List(Box::new(Bytes(64)), 21)),
            ],
        ),
    ]
}

// Metered growth for each of 32 additions is at most 166 bytes
// (66 key + 4 header + 32 principal + 64 overhead). Removals shrink.
// The auditor uses up to 1198 bytes. Allow another 1682 for the key,
// locked balance and queue records. A verdict changes up to 21 balances,
// six absence records, an audit, the provider bond and the queue.
// The retirement index adds at most 35 markers of 138 bytes and
// one head of 104 bytes to enrollment. Later updates need fewer.
pub fn state_bytes(code: u16) -> Option<u64> {
    match code {
        JOIN | UPDATE | REGISTER | RETIRE | CHALLENGE | APPEAL => Some(16_384),
        RESPONSE => Some(20 * 2048),
        VERDICT => Some(2 * 16_384),
        _ => None,
    }
}
pub fn op_work(code: u16) -> Option<u64> {
    match code {
        JOIN | UPDATE => Some(500_000),
        REGISTER | RETIRE | CHALLENGE | APPEAL => Some(800_000),
        // A maximum of 2 panels, 1344 selection attempts and 21 signatures per panel.
        RESPONSE => Some(20 * 90_000),
        VERDICT => Some(2 * 2_000_000),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
pub struct Ballot {
    pub id: B32,
    pub round: u8,
    pub votes: Vec<u8>,
    pub bits: u32,
    pub signatures: Vec<[u8; 64]>,
}
#[derive(Debug, PartialEq)]
pub struct Response {
    pub id: B32,
    pub kind: u16,
    pub index: u16,
    pub hash: B32,
    pub cid: Vec<u8>,
}
#[derive(Debug, PartialEq)]
pub enum Operation {
    Proof { receipt: Vec<u8>, sig: [u8; 64] },
    Respond(Vec<Response>),
    Register { model: B32, index: u16, id: B32, cid: Vec<u8> },
    Retire(u16),
    Challenge(B32),
    Verdict(Vec<Ballot>),
    Appeal(B32),
    Join { verify: B32, bond: u128, models: Vec<B32> },
    Update { models: Vec<B32>, exit: bool },
}
fn models(v: &Value, exit: bool) -> Result<Vec<B32>, Reject> {
    let bad = Reject::new(0x3004);
    let list = v.as_list().ok_or(bad)?;
    if list.len() > 32 || list.is_empty() != exit {
        return Err(bad);
    }
    let mut ids = Vec::with_capacity(list.len());
    for item in list {
        let id = item.as_b32().ok_or(bad)?;
        if id == ZERO32 || ids.contains(&id) {
            return Err(bad);
        }
        ids.push(id);
    }
    Ok(ids)
}

fn response(v: &Value) -> Result<Response, Reject> {
    let bad = Reject::new(codes::MALFORMED);
    let [id, Value::Uint(kind), Value::Uint(index), hash, Value::Bytes(cid), Value::Bytes(path)] =
        v.as_struct().ok_or(bad)?
    else {
        return Err(bad);
    };
    if !path.is_empty() || !crate::ids::is_cid(cid) || hash.as_b32() == Some(ZERO32) {
        return Err(bad);
    }
    Ok(Response {
        id: id.as_b32().ok_or(bad)?,
        kind: (*kind).try_into().map_err(|_| bad)?,
        index: (*index).try_into().map_err(|_| bad)?,
        hash: hash.as_b32().ok_or(bad)?,
        cid: cid.clone(),
    })
}
fn ballot(v: &Value) -> Result<Ballot, Reject> {
    let bad = Reject::new(0x3046);
    let [id, Value::Uint(round @ 1..=4), Value::List(votes), Value::Uint(bits), Value::List(sigs)] =
        v.as_struct().ok_or(bad)?
    else {
        return Err(bad);
    };
    let bits = u32::try_from(*bits).map_err(|_| bad)?;
    let (size, quorum) = if *round == 4 { (21, 15) } else { (7, 5) };
    if bits >> size != 0
        || bits.count_ones() < quorum
        || votes.len() != bits.count_ones() as usize
        || sigs.len() != votes.len()
    {
        return Err(bad);
    }
    let votes = votes
        .iter()
        .map(|v| match v {
            Value::Uint(n @ 1..=6) => Ok(*n as u8),
            _ => Err(bad),
        })
        .collect::<Result<_, _>>()?;
    let signatures =
        sigs.iter().map(|v| v.as_bytes().ok_or(bad)?.try_into().map_err(|_| bad)).collect::<Result<_, _>>()?;
    Ok(Ballot { id: id.as_b32().ok_or(bad)?, round: *round as u8, votes, bits, signatures })
}
pub fn parse(code: u16, body: &Value, h: &TxHeader) -> Result<Operation, Reject> {
    if fields(code).is_none() {
        return Err(Reject::new(codes::UNKNOWN_OP));
    }
    if h.key_type != 1
        || h.principal == ZERO32
        || h.auth_ref != ZERO32
        || h.key_id[..12] != [0; 12]
        || h.key_id == ZERO32
    {
        return Err(Reject::new(codes::HEADER_RULE));
    }
    let bad = Reject::new(codes::MALFORMED);
    Ok(match (code, body.as_struct().ok_or(bad)?) {
        (REGISTER, [model, Value::Uint(index), id, Value::Bytes(cid)])
            if crate::ids::is_cid(cid) && id.as_b32() != Some(ZERO32) =>
        {
            Operation::Register {
                model: model.as_b32().ok_or(bad)?,
                index: (*index).try_into().map_err(|_| bad)?,
                id: id.as_b32().ok_or(bad)?,
                cid: cid.clone(),
            }
        }
        (RETIRE, [Value::Uint(index)]) => Operation::Retire((*index).try_into().map_err(|_| bad)?),
        (CHALLENGE, [Value::Uint(1), Value::Bytes(r), Value::Bytes(sig), id])
            if r.len() <= 2048 && id.as_b32() == Some(ZERO32) =>
        {
            Operation::Proof { receipt: r.clone(), sig: sig.as_slice().try_into().map_err(|_| Reject::new(0x3043))? }
        }
        (RESPONSE, [Value::List(items)]) if (1..=20).contains(&items.len()) => {
            Operation::Respond(items.iter().map(response).collect::<Result<_, _>>()?)
        }
        (CHALLENGE, [Value::Uint(3), Value::Bytes(r), Value::Bytes(sig), id]) if r.is_empty() && sig.is_empty() => {
            Operation::Challenge(id.as_b32().ok_or(bad)?)
        }
        (VERDICT, [Value::List(items)]) if (1..=2).contains(&items.len()) => {
            Operation::Verdict(items.iter().map(ballot).collect::<Result<_, _>>()?)
        }
        (APPEAL, [id]) => Operation::Appeal(id.as_b32().ok_or(bad)?),
        (JOIN, [v, Value::Uint(bond), m]) => {
            Operation::Join { verify: v.as_b32().ok_or(bad)?, bond: *bond, models: models(m, false)? }
        }
        (UPDATE, [m, Value::Uint(exit @ 0..=1)]) => {
            Operation::Update { models: models(m, *exit == 1)?, exit: *exit == 1 }
        }
        _ => return Err(bad),
    })
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !matches!(rules.joint_version(), 19 | 20) || h.rule_version != rules.version || !rules.runs(code, 1) {
        return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
    }
    parse(code, body, h).map(drop)
}

// Off-chain objects have their own registry. They never enter the op table.
use crate::schema::{Reader, Registry};
pub fn signed_types() -> &'static Registry {
    use std::sync::OnceLock;
    use Ty::*;
    static TYPES: OnceLock<Registry> = OnceLock::new();
    TYPES.get_or_init(|| {
        Registry::with_structs(vec![
            (
                "AiReceipt",
                vec![
                    ("v", Uint(16)),
                    ("provider", BytesN(32)),
                    ("keyIndex", Uint(16)),
                    ("hour", Uint(32)),
                    ("index", Uint(32)),
                    ("channelId", BytesN(32)),
                    ("requestId", BytesN(32)),
                    ("prevReceipt", BytesN(32)),
                    ("modelId", BytesN(32)),
                    ("class", Uint(8)),
                    ("engineBuild", BytesN(32)),
                    ("decodeMode", Uint(8)),
                    ("temperatureMilli", Uint(32)),
                    ("seed", Uint(64)),
                    ("samplerHash", BytesN(32)),
                    ("requestCommit", BytesN(32)),
                    ("inputCommit", BytesN(32)),
                    ("outputCommit", BytesN(32)),
                    ("nIn", Uint(32)),
                    ("nOut", Uint(32)),
                    ("priceInPerM", Uint(128)),
                    ("priceOutPerM", Uint(128)),
                    ("charge", Uint(128)),
                    ("cumulative", Uint(128)),
                    ("startedAt", Uint(64)),
                    ("ttftMs", Uint(32)),
                    ("durationMs", Uint(32)),
                    ("finish", Uint(8)),
                ],
            ),
            (
                "AiHourLeaf",
                vec![
                    ("provider", BytesN(32)),
                    ("keyIndex", Uint(16)),
                    ("hour", Uint(32)),
                    ("count", Uint(32)),
                    ("receiptsRoot", BytesN(32)),
                    ("gross", Uint(128)),
                ],
            ),
        ])
    })
}
pub fn digest(network: &B32, hash: &B32) -> B32 {
    crate::hash::keccak256_parts(&[b"\x19\x01", &crate::envelope::domain_separator(network), hash])
}
pub struct Evidence {
    pub digest: B32,
    pub provider: B32,
    pub key: u16,
    pub hour: u32,
    pub index: u32,
    pub model: B32,
    pub proved: bool,
    pub tokens: u64,
}
pub fn decode_evidence(network: &B32, kind: u8, bytes: &[u8]) -> Option<Evidence> {
    let name = match kind {
        1 => "AiReceipt",
        2 => "AiHourLeaf",
        _ => return None,
    };
    let reg = signed_types();
    let mut r = Reader::new(bytes);
    let v = reg.decode(&Ty::Struct(name), &mut r).ok()?;
    r.finish().ok()?;
    let f = v.as_struct()?;
    let i = usize::from(kind == 1);
    if i == 1 && (f[0].as_uint()? != 1 || !(1..=3).contains(&f[9].as_uint()?) || !(1..=6).contains(&f[27].as_uint()?)) {
        return None;
    }
    if i == 0 && f[3].as_uint()? == 0 {
        return None;
    }
    let provider = f[i].as_b32()?;
    if provider[..12] != [0; 12] || provider == ZERO32 {
        return None;
    }
    Some(Evidence {
        digest: digest(network, &reg.hash_struct(name, &v).ok()?),
        provider,
        key: f[i + 1].as_uint()? as u16,
        hour: f[i + 2].as_uint()? as u32,
        index: if i == 1 { f[4].as_uint()? as u32 } else { 0 },
        model: if i == 1 { f[8].as_b32()? } else { ZERO32 },
        proved: i == 1 && f[9].as_uint()? == 2 && f[11].as_uint()? == 0,
        tokens: if i == 1 { (f[18].as_uint()? + f[19].as_uint()?) as u64 } else { 0 },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_headers_and_bounds() {
        let h = TxHeader {
            key_type: 1,
            principal: [1; 32],
            key_id: crate::hash::address_word(&[2; 20]),
            ..Default::default()
        };
        let b =
            |n: u8| Value::Struct(vec![Value::List((1..=n).map(|i| Value::b32(&[i; 32])).collect()), Value::Uint(0)]);
        assert!(parse(UPDATE, &b(32), &h).is_ok());
        assert!(parse(UPDATE, &b(33), &h).is_err());
        assert!(parse(UPDATE, &b(0), &h).is_err());
        assert!(parse(UPDATE, &b(1), &TxHeader { auth_ref: [1; 32], ..h }).is_err());
        for code in [0x1020, 0x1034] {
            assert!(fields(code).is_none() && op_work(code).is_none() && state_bytes(code).is_none());
        }
    }
}
