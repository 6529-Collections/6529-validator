//! A seeded class fixes its facts before its first unit is issued.
use super::*;
use Ty::{BytesN, Set, Uint};

/// NF3 needs both operations and an authenticated beacon. The first chain
/// has no such service yet. Only the isolated clocks have fixture outputs.
pub fn available(rules: &Rules) -> bool {
    if !rules.runs(SEED_TERMS_SET, 1) || !rules.runs(SEED_FINALIZE, 1) {
        return false;
    }
    #[cfg(any(test, feature = "test-clock"))]
    {
        rules.network_id != crate::ids::NETWORK_ID_CHAIN_1
            && (!crate::actions::candidate(rules.version) || crate::actions::active(rules))
    }
    #[cfg(not(any(test, feature = "test-clock")))]
    {
        false
    }
}

pub fn fields(code: u16) -> Fields {
    if code == SEED_TERMS_SET {
        vec![
            ("workId", BytesN(32)),
            ("classIndex", Uint(8)),
            ("source", Uint(8)),
            ("network", BytesN(32)),
            ("facts", Uint(8)),
            ("factCategory", BytesN(32)),
            ("factScope", Uint(8)),
            ("factScopeId", BytesN(32)),
        ]
    } else {
        vec![("workId", BytesN(32)), ("classIndex", Uint(8)), ("serials", Set(Box::new(Uint(64)), 16))]
    }
}
#[derive(Debug, PartialEq, Eq)]
pub struct Terms {
    pub id: B32,
    pub index: u8,
    pub network: B32,
    pub facts: u8,
    pub category: B32,
    pub scope: u8,
    pub subject: B32,
}
fn byte(v: &Value) -> Result<u8, Reject> {
    v.as_uint().and_then(|x| x.try_into().ok()).ok_or(Reject::new(codes::MALFORMED))
}
pub fn parse(code: u16, a: &[Value]) -> Result<Action, Reject> {
    let malformed = Reject::new(codes::MALFORMED);
    if a.len() != fields(code).len() {
        return Err(malformed);
    }
    let id = word(&a[0], 1, 0)?;
    let index = byte(&a[1])?;
    if index == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if code == SEED_FINALIZE {
        let list = a[2].as_list().ok_or(malformed)?;
        if !(1..=16).contains(&list.len()) {
            return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
        }
        let mut serials = Vec::with_capacity(list.len());
        for (i, v) in list.iter().enumerate() {
            let serial = v.as_uint().and_then(|x| u64::try_from(x).ok()).ok_or(malformed)?;
            if serials.last().is_some_and(|n| *n >= serial) {
                return Err(Reject::field(codes::UNSORTED_SET, 3, i as u32 + 1));
            }
            serials.push(serial);
        }
        return Ok(Action::Finalize(id, index, serials));
    }
    if byte(&a[2])? != 1 {
        return Err(Reject::field(codes::BAD_ENUM, 3, 0));
    }
    let network = word(&a[3], 4, 0)?;
    let facts = byte(&a[4])?;
    if facts & 2 != 0 {
        return Err(Reject::field(codes::BAD_ENUM, 5, 0));
    }
    if facts & 0xe0 != 0 {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    let category = a[5].as_b32().ok_or(malformed)?;
    if (facts & 4 == 0) != (category == ZERO32) {
        return Err(Reject::field(codes::FIELD_RULE, 6, 0));
    }
    let scope = byte(&a[6])?;
    if if facts & 16 == 0 { scope != 0 } else { !matches!(scope, 1 | 2) } {
        return Err(Reject::field(codes::FIELD_RULE, 7, 0));
    }
    let subject = a[7].as_b32().ok_or(malformed)?;
    if (facts & 16 == 0) != (subject == ZERO32) {
        return Err(Reject::field(codes::FIELD_RULE, 8, 0));
    }
    Ok(Action::Terms(Terms { id, index, network, facts, category, scope, subject }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{List, Uint};
    #[test]
    fn nft_works_seed_facts_must_bind_exact_arguments() {
        let z = || Value::b32(&ZERO32);
        let word = || Value::b32(&[5; 32]);
        let mut args = vec![word(), Uint(1), Uint(1), word(), Uint(0), z(), Uint(0), z()];
        assert!(parse(SEED_TERMS_SET, &args).is_ok());
        for facts in [2, 32, 4, 16] {
            args[4] = Uint(facts);
            assert!(parse(SEED_TERMS_SET, &args).is_err());
        }
        args[4] = Uint(29);
        args[5] = word();
        args[6] = Uint(2);
        args[7] = word();
        assert!(parse(SEED_TERMS_SET, &args).is_ok());
        args[2] = Uint(2);
        assert_eq!(parse(SEED_TERMS_SET, &args), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
        let queue = |v| parse(SEED_FINALIZE, &[word(), Uint(1), List(v)]);
        assert!(queue(vec![Uint(1), Uint(2)]).is_ok());
        assert!(queue(vec![]).is_err());
        assert!(queue(vec![Uint(2), Uint(1)]).is_err());
        assert!(queue(vec![Uint(2), Uint(2)]).is_err());
        assert!(queue((1..=17).map(Uint).collect()).is_err());
    }
}
