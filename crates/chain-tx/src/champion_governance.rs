//! A vote names an existing act. Only its recorded choices can win.
//! The preview uses a bound wallet and numbered choices from one.
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};
mod advance;
pub use advance::{advance, Advance};
pub(crate) use advance::{advance_fields, member_check};

pub mod finding;
pub mod rotation;
pub const VOTE: u16 = 0x1113;
pub const RESHARE: u16 = 0x1112;
pub struct Reshare {
    pub champion: B32,
    pub term: u32,
    pub revision: u32,
    pub day: u32,
    pub key: B32,
    pub commitments: B32,
}
pub fn reshare(body: &Value) -> Result<Reshare, Reject> {
    let Some([c, t, r, d, k, m]) = body.as_struct() else { return Err(Reject::field(codes::MALFORMED, 0, 0)) };
    let id = |v: &Value, i| v.as_b32().filter(|x| *x != ZERO32).ok_or(Reject::field(codes::FIELD_RULE, i, 0));
    let n =
        |v: &Value, i| v.as_uint().and_then(|n| u32::try_from(n).ok()).ok_or(Reject::field(codes::FIELD_RULE, i, 0));
    let data = Reshare {
        champion: id(c, 1)?,
        term: n(t, 2)?,
        revision: n(r, 3)?,
        day: n(d, 4)?,
        key: id(k, 5)?,
        commitments: id(m, 6)?,
    };
    if data.revision == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    Ok(data)
}
pub fn fields(code: u16) -> Option<Fields> {
    match code {
        finding::CODE => Some(finding::fields()),
        VOTE => Some(vec![("actDigest", Ty::BytesN(32)), ("choice", Ty::Uint(8))]),
        RESHARE => Some(vec![
            ("championId", Ty::BytesN(32)),
            ("term", Ty::Uint(32)),
            ("revision", Ty::Uint(32)),
            ("rosterDay", Ty::Uint(32)),
            ("keyId", Ty::BytesN(32)),
            ("commitmentsRoot", Ty::BytesN(32)),
        ]),
        _ => None,
    }
}
pub fn vote(body: &Value) -> Result<(B32, u8), Reject> {
    let Some([digest, choice]) = body.as_struct() else { return Err(Reject::field(codes::MALFORMED, 0, 0)) };
    let id = digest.as_b32().filter(|id| *id != ZERO32).ok_or(Reject::field(codes::FIELD_RULE, 1, 0))?;
    let choice = choice.as_uint().filter(|v| (1..=8).contains(v)).ok_or(Reject::field(codes::FIELD_RULE, 2, 0))?;
    Ok((id, choice as u8))
}
pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !matches!(rules.joint_version(), 19 | 20)
        || !rules.network()
        || h.rule_version != rules.version
        || match code {
            VOTE => false,
            RESHARE => !rules.champion_keys(),
            finding::CODE => !rules.accepts_op(finding::CODE, 1),
            _ => true,
        }
    {
        return Err(Reject::field(codes::UNKNOWN_VERSION, 0, 0));
    }
    if h.key_type != 1 || h.principal == ZERO32 || h.key_id == ZERO32 || h.auth_ref != ZERO32 {
        return Err(Reject::field(codes::KEY_TYPE_NOT_ALLOWED, 0, 0));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::new(codes::SPONSOR_INVALID));
    }
    if code == finding::CODE {
        finding::parse(body).map(|_| ())
    } else if code == RESHARE {
        reshare(body).map(|_| ())
    } else {
        vote(body).map(|_| ())
    }
}
/// Two bounded reads, two writes and decoding a 64-member snapshot.
pub fn op_work(code: u16) -> Option<u64> {
    op_work_at(code, crate::work::TrialQuotes::W1)
}

pub(crate) fn op_work_at(code: u16, quotes: crate::work::TrialQuotes) -> Option<u64> {
    match code {
        VOTE => Some(32_000),
        finding::CODE => Some(finding::BASE),
        RESHARE => Some(quotes.reshare),
        _ => None,
    }
}
/// 66 bytes of key, 5 of value and 64 of leaf overhead. The tally is fixed.
pub fn state_bytes(code: u16) -> Option<u64> {
    // A 64-member public snapshot, one ballot and one counter.
    match code {
        VOTE => Some(135),
        finding::CODE => Some(2_500),
        RESHARE => Some(2_800),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_body_and_hash_vectors() {
        use crate::{
            hash::{hex, keccak256},
            schema::{Reader, Registry},
        };
        use Value::{Struct, Uint};
        let vote = Struct(vec![Value::b32(&[5; 32]), Uint(2)]);
        let renewal = Struct(vec![
            Value::b32(&[6; 32]),
            Uint(7),
            Uint(8),
            Uint(20555),
            Value::b32(&[9; 32]),
            Value::b32(&[10; 32]),
        ]);
        let cases = [
            (
                VOTE,
                "ChampionVoteBody",
                vote,
                33,
                "0x969bef87679027ca518fc7c1ce17cb1c5d934c9aca55742bd3a17acdd1e3adea",
                "0x80f252145d6c3474fbd56fb46dd76332677a03898d79ed581cf6466619c0a8cd",
            ),
            (
                RESHARE,
                "KeyCommitteeReshareBody",
                renewal,
                108,
                "0x1b599250e7386384dc4f9703a102825ba9540f20a7428a7c9d3c1332ccc1eb4c",
                "0xf1cab7ac6ae7b23833415a601de67776a5e57bfc3dbcec5071b8c0340170d351",
            ),
        ];
        for (code, name, body, len, ce_hash, struct_hash) in cases {
            let registry = Registry::with_structs(vec![(name, fields(code).unwrap())]);
            let ty = Ty::Struct(name);
            let raw = registry.encode_vec(&ty, &body).unwrap();
            assert_eq!(raw.len(), len);
            assert_eq!(hex(&keccak256(&raw)), ce_hash);
            assert_eq!(hex(&registry.hash_struct(name, &body).unwrap()), struct_hash);
            assert_eq!(registry.decode(&ty, &mut Reader::new(&raw)), Ok(body));
            assert!(registry.decode(&ty, &mut Reader::new(&raw[..len - 1])).is_err());
        }
    }

    #[test]
    fn vote_domain_and_closed_codes() {
        let r = Rules::rule19_preview([3; 32]);
        let mut h = TxHeader {
            rule_version: 19,
            fee_mode: 3,
            key_type: 1,
            key_id: [6; 32],
            principal: [4; 32],
            ..Default::default()
        };
        let body = Value::Struct(vec![Value::b32(&[5; 32]), Value::Uint(1)]);
        assert!(check(VOTE, &body, &h, &r).is_ok());
        for code in [0x110e, 0x110f, 0x1111, 0x1114, 0x1136, 0x1137] {
            assert_eq!(fields(code).is_some(), code == finding::CODE);
            assert!(check(code, &body, &h, &r).is_err());
        }
        let mut switched = r.clone();
        switched.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert_eq!(check(VOTE, &body, &h, &switched).unwrap_err().code, codes::UNKNOWN_VERSION);
        h.rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        check(VOTE, &body, &h, &switched).unwrap();
        h.rule_version = 19;
        h.fee_mode = 0;
        assert_eq!(check(VOTE, &body, &h, &r).unwrap_err().code, codes::SPONSOR_INVALID);
        h.fee_mode = 3;
        h.sponsor_ref = [2; 32];
        assert_eq!(check(VOTE, &body, &h, &r).unwrap_err().code, codes::SPONSOR_INVALID);
        h.sponsor_ref = ZERO32;
        h.auth_ref = [3; 32];
        assert_eq!(check(VOTE, &body, &h, &r).unwrap_err().code, codes::KEY_TYPE_NOT_ALLOWED);
        h.auth_ref = ZERO32;
        switched.version = 21;
        assert_eq!(check(VOTE, &body, &h, &switched).unwrap_err().code, codes::UNKNOWN_VERSION);
        let mut old = r.clone();
        old.version = 18;
        assert!(check(VOTE, &body, &h, &old).is_err());
        for choice in [0, 9, 256] {
            assert!(vote(&Value::Struct(vec![Value::b32(&[5; 32]), Value::Uint(choice)])).is_err());
        }
        h.key_type = 2;
        assert!(check(VOTE, &body, &h, &r).is_err());
        h.key_type = 1;
        h.principal = ZERO32;
        assert!(check(VOTE, &body, &h, &r).is_err());
    }
}
