//! Test rules for the wallet market. Fee-bearing legs open only where settlement supports both sides.
use crate::{
    codes::Reject,
    hash::ZERO32,
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Ty, Value},
};

pub const MAX: u128 = 21 * 10u128.pow(27);
pub fn nested() -> Vec<(&'static str, Fields)> {
    use Ty::{BytesN as B, Uint as U};
    vec![
        (
            "Fill",
            vec![
                ("orderRef", B(32)),
                ("quantity", U(64)),
                ("serial", U(64)),
                ("limit", U(128)),
                ("takerFee", Ty::Struct("Fee")),
                ("signed", Ty::Opt(Box::new(Ty::Bytes(crate::market_ops::MAX_SIGNED_BYTES)))),
                (
                    "coSigs",
                    Ty::List(Box::new(Ty::Bytes(crate::market_ops::SIG_BYTES as u32)), crate::market_ops::MAX_CO_SIGS),
                ),
            ],
        ),
        (
            "Leg",
            vec![("workId", B(32)), ("classIndex", U(8)), ("serial", U(64)), ("quantity", U(64)), ("minBasis", U(128))],
        ),
        ("MarketClause", vec![("field", U(8)), ("arg", U(8)), ("lo", U(64)), ("hi", U(64))]),
        ("MarketCancelEntry", vec![("kind", U(8)), ("id", B(32))]),
    ]
}

pub fn fields(code: u16) -> Option<Fields> {
    use Ty::{BytesN as B, Struct as S, Uint as U};
    Some(match code {
        0x1420 => vec![("maker", B(32)), ("counter", U(64))],
        0x1421 => vec![("mode", U(8)), ("fills", Ty::List(Box::new(S("Fill")), 16)), ("maxTotal", U(128))],
        0x1422 => vec![
            ("kind", U(8)),
            ("workId", B(32)),
            ("classIndex", U(8)),
            ("serial", U(64)),
            ("quantity", U(64)),
            ("reserve", U(128)),
            ("payAsset", B(32)),
            ("startMs", U(64)),
            ("endMs", U(64)),
            ("sellerFee", S("Fee")),
            ("bind", B(32)),
            ("minKeep", U(128)),
        ],
        0x1423 => vec![("auctionId", B(32)), ("unitBid", U(128)), ("fee", S("Fee"))],
        0x1424 => vec![("auctionId", B(32))],
        0x1425 => vec![
            ("workId", B(32)),
            ("classIndex", U(8)),
            ("level", U(8)),
            ("quantity", U(64)),
            ("unitPrice", U(128)),
            ("fee", S("Fee")),
        ],
        0x1426 => vec![("workId", B(32)), ("classIndex", U(8)), ("bidIds", Ty::Set(Box::new(B(32)), 16))],
        0x1427 => vec![("workId", B(32)), ("classIndex", U(8)), ("resale", S("ResaleTerms"))],
        0x1428 => vec![("sealedId", B(32)), ("commitment", B(32)), ("deposit", U(128))],
        0x1429 => vec![("sealedId", B(32)), ("bidder", B(32)), ("unitBid", U(128)), ("fee", S("Fee")), ("salt", B(32))],
        0x142a => vec![("sealedId", B(32)), ("bidders", Ty::Set(Box::new(B(32)), 16))],
        0x142b => vec![
            ("lotSide", U(8)),
            ("workId", B(32)),
            ("classIndex", U(8)),
            ("serials", Ty::List(Box::new(U(64)), 16)),
            ("quantity", U(64)),
            ("unitPrice", U(128)),
            ("payAsset", B(32)),
            ("extras", Ty::List(Box::new(S("Leg")), 8)),
            ("expiresMs", U(64)),
            ("taker", B(32)),
            ("makerFee", S("Fee")),
            ("bind", B(32)),
            ("minKeep", U(128)),
        ],
        0x142c => vec![
            ("basketId", B(32)),
            ("lotSerials", Ty::List(Box::new(U(64)), 16)),
            ("extraSerials", Ty::List(Box::new(U(64)), 8)),
            ("minBasis", Ty::List(Box::new(U(128)), 8)),
            ("limit", U(128)),
            ("takerFee", S("Fee")),
        ],
        0x142d => vec![
            ("workId", B(32)),
            ("classIndex", U(8)),
            ("quantity", U(64)),
            ("unitPrice", U(128)),
            ("payAsset", B(32)),
            ("expiresMs", U(64)),
            ("taker", B(32)),
            ("makerFee", S("Fee")),
            ("bind", B(32)),
            ("clauses", Ty::List(Box::new(S("MarketClause")), 4)),
        ],
        0x142e => vec![("offerId", B(32)), ("serial", U(64)), ("limit", U(128)), ("takerFee", S("Fee"))],
        0x142f => vec![("entries", Ty::Set(Box::new(S("MarketCancelEntry")), 16))],
        _ => return None,
    })
}

pub fn check(code: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    check_version(code, 1, body, h, rules)
}

/// The signed version selects the body, including the minimum for a basket sale.
pub fn check_version(code: u16, version: u16, body: &Value, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    if !matches!(h.joint_version(), 19 | 20) || h.rule_version != rules.version {
        return Err(Reject::header(0x010a, 1));
    }
    if code == 0x1427 && rules.joint_19() {
        use crate::codes;
        if !rules.runs(0x1415, 1) || !rules.runs(0x1427, 1) {
            return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
        }
        if h.key_type != 1 || h.auth_ref != ZERO32 {
            return Err(Reject::header(codes::WALLET_ONLY_OP, 3));
        }
        if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
            return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
        }
    }
    if (h.principal != ZERO32) != (code == 0x1427) {
        return Err(Reject::header(0x020c, 2));
    }
    if !crate::devnet::wallet_entry(code, h, rules) {
        return Err(Reject::header(0x020d, 3));
    }
    if version != 1 {
        if version != 2 || code != 0x142c || !crate::actions::active(rules) || !rules.accepts_op(code, version) {
            return Err(Reject::new(crate::codes::UNKNOWN_VERSION));
        }
        let a = body.as_struct().filter(|a| a.len() == 7).ok_or(Reject::field(0x109, 0, 0))?;
        validate(code, &Value::Struct(a[..6].to_vec()))?;
        let min = a[6].as_uint().filter(|v| *v <= rules.max_amount).ok_or(Reject::field(0x0109, 7, 0))?;
        if min > 0 && (a[1].as_list() != Some(&[]) || a[3].as_list() != Some(&[])) {
            return Err(Reject::field(0x010d, 7, 0));
        }
        return Ok(());
    }
    validate(code, body)?;
    if code == 0x142d {
        let clauses = body.as_struct().and_then(|a| a[9].as_list()).ok_or(Reject::new(0x109))?;
        for (i, v) in clauses.iter().enumerate() {
            let field = v.as_struct().and_then(|a| a[0].as_uint()).ok_or(Reject::new(0x109))?;
            let enabled = match field {
                4 => rules.runs(crate::nft_works::STATE_FIRE, 1),
                5 => rules.runs(0x1430, 1),
                6 => crate::nft_works::seed::available(rules),
                _ => true,
            };
            if !enabled {
                return Err(Reject::field(0x10a, 10, i as u32 + 1));
            }
        }
    }
    if code == 0x1421 {
        let mut seen = std::collections::BTreeSet::new();
        for (i, v) in body.as_struct().and_then(|a| a[1].as_list()).ok_or(Reject::new(0x0109))?.iter().enumerate() {
            let err = |code| Reject::field(code, 2, i as u32 + 1);
            let fill = v.as_struct().and_then(crate::market_ops::OrderFill::from_fields).ok_or_else(|| err(0x109))?;
            crate::market_ops::check_fill(&fill, rules).map_err(|e| err(e.code))?;
            if !seen.insert(fill.order_ref) {
                return Err(err(0x10d));
            }
        }
    }
    Ok(())
}

pub fn validate(code: u16, body: &Value) -> Result<(), Reject> {
    let invalid = |i| Reject::field(0x109, i, 0);
    let schema = fields(code).ok_or(Reject::new(0x10a))?;
    let a = body.as_struct().filter(|a| a.len() == schema.len()).ok_or_else(|| invalid(0))?;
    for (i, ((_, ty), v)) in schema.iter().zip(a).enumerate() {
        let f = i as u32 + 1;
        match ty {
            Ty::List(_, _) if matches!(code, 0x142b | 0x142c) && v.as_list() == Some(&[]) => (),
            Ty::BytesN(32) if code == 0x142b && f == 10 => {
                if !v.as_b32().is_some_and(|b| b == ZERO32 || crate::hash::word_address(&b).is_some()) {
                    return Err(invalid(f));
                }
            }
            Ty::Set(_, 16) if code == 0x142a && v.as_list() == Some(&[]) => (),
            Ty::BytesN(32) if code == 0x1429 && f == 5 && v.as_b32().is_some() => (),
            Ty::List(_, cap) | Ty::Set(_, cap)
                if v.as_list().is_some_and(|l| !l.is_empty() && l.len() <= *cap as usize) => {}
            Ty::BytesN(32)
                if code == 0x142d
                    && f == 7
                    && v.as_b32().is_some_and(|b| b == ZERO32 || crate::hash::word_address(&b).is_some()) => {}
            Ty::BytesN(32) if code == 0x142d && f == 7 => return Err(invalid(f)),
            Ty::BytesN(32) if v.as_b32().is_some_and(|b| b != ZERO32) => (),
            Ty::BytesN(_) => return Err(Reject::field(0x10d, f, 0)),
            Ty::Uint(bits) if v.as_uint().is_some_and(|n| *bits == 128 || n < (1u128 << bits)) => (),
            Ty::Struct("ResaleTerms") => {
                let r = v.as_struct().and_then(crate::nft_ops::ResaleTerms::from_fields).ok_or_else(|| invalid(f))?;
                match r.base {
                    0 if r != Default::default() => return Err(invalid(f)),
                    0 => (),
                    1 if r.price_rate_bps != 0 => return Err(invalid(f)),
                    1 | 2 if r.rate_bps > 0 => (),
                    1 | 2 => return Err(invalid(f)),
                    _ => return Err(Reject::field(0x10a, f, 0)),
                }
                if r.min_per_sale > MAX
                    || r.max_per_sale > MAX
                    || r.max_per_sale != 0 && r.min_per_sale > r.max_per_sale
                {
                    return Err(invalid(f));
                }
            }
            Ty::Struct("Fee") => {
                let x = v.as_struct().and_then(crate::market_ops::Fee::from_fields).ok_or_else(|| invalid(f))?;
                if x.bps > 10_000 || x.flat > MAX {
                    return Err(invalid(f));
                }
                if x.recipient == ZERO32 && (x.bps != 0 || x.flat != 0) {
                    return Err(Reject::field(0x10d, f, 0));
                }
            }
            Ty::Struct(_) => return Err(Reject::field(0x10a, f, 0)),
            _ => return Err(invalid(f)),
        }
    }
    let n = |i: usize| a[i - 1].as_uint().unwrap_or_default();
    match code {
        0x1421 if !matches!(n(1), 1 | 2) => return Err(Reject::field(0x10a, 1, 0)),
        0x1421 if n(3) > MAX => return Err(invalid(3)),
        0x1422 => {
            if !matches!(n(1), 1 | 3) {
                return Err(Reject::field(0x10a, 1, 0));
            }
            if n(3) == 0 {
                return Err(invalid(3));
            }
            if n(5) == 0 || n(5) > i64::MAX as u128 || n(4) != 0 && n(5) != 1 {
                return Err(invalid(5));
            }
            if n(6) == 0 || n(6) > MAX / n(5) {
                return Err(invalid(6));
            }
            if n(9) <= n(8) || n(9) > i64::MAX as u128 {
                return Err(invalid(9));
            }
            if n(12) > n(6) || n(1) == 3 && n(12) != 0 {
                return Err(Reject::field(0x10d, 12, 0));
            }
        }
        0x1425..=0x1427 if n(2) == 0 => return Err(invalid(2)),
        0x1425 if n(3) > 127 => return Err(invalid(3)),
        0x1425 if !(1..=i64::MAX as u128).contains(&n(4)) => return Err(invalid(4)),
        0x1425 if !(1..=MAX).contains(&n(5)) => return Err(invalid(5)),
        0x1426 => {
            let mut prev = ZERO32;
            for (i, v) in a[2].as_list().ok_or_else(|| invalid(3))?.iter().enumerate() {
                let id = v.as_b32().ok_or_else(|| invalid(3))?;
                if id <= prev {
                    return Err(Reject::field(0x10d, 3, i as u32 + 1));
                }
                prev = id;
            }
        }

        0x1428 | 0x1429 if !(1..=MAX).contains(&n(3)) => return Err(invalid(3)),
        0x142a => {
            let mut prev = ZERO32;
            for (i, v) in a[1].as_list().ok_or_else(|| invalid(2))?.iter().enumerate() {
                let id = v.as_b32().ok_or_else(|| invalid(2))?;
                if id <= prev {
                    return Err(Reject::field(0x10d, 2, i as u32 + 1));
                }
                prev = id;
            }
        }
        0x142b | 0x142c => {
            let create = code == 0x142b;
            let f = if create { 4 } else { 2 };
            let list = a[f - 1].as_list().ok_or_else(|| invalid(f as u32))?;
            let mut prev = 0;
            for (i, u) in list.iter().enumerate() {
                let n = u.as_uint().ok_or_else(|| invalid(f as u32))?;
                if n <= prev || n > u64::MAX as u128 {
                    return Err(Reject::field(0x10d, f as u32, i as u32 + 1));
                }
                prev = n;
            }
            if create {
                if !matches!(n(1), 1 | 2) {
                    return Err(Reject::field(0x10a, 1, 0));
                }
                if n(3) == 0 {
                    return Err(invalid(3));
                }
                if !(1..=i64::MAX as u128).contains(&n(5)) || !list.is_empty() && n(5) != list.len() as u128 {
                    return Err(invalid(5));
                }
                if n(6) > MAX / n(5) {
                    return Err(invalid(6));
                }
                if n(1) == 2 {
                    let fee =
                        a[10].as_struct().and_then(crate::market_ops::Fee::from_fields).ok_or_else(|| invalid(11))?;
                    let rate = crate::market_ops::fee(&fee, n(5) * n(6), n(5) as u64).ok_or_else(|| invalid(6))?;
                    if rate > (MAX - n(5) * n(6)) / 2 {
                        return Err(invalid(6));
                    }
                }
                let extras = a[7].as_list().ok_or_else(|| invalid(8))?;
                if n(6) == 0 {
                    if n(1) == 2 || extras.is_empty() {
                        return Err(Reject::field(0x10d, 6, 0));
                    }
                    if a[10]
                        .as_struct()
                        .and_then(crate::market_ops::Fee::from_fields)
                        .is_none_or(|f| f.recipient != ZERO32)
                    {
                        return Err(Reject::field(0x10d, 11, 0));
                    }
                }
                let mut prev = None;
                for (i, x) in extras.iter().enumerate() {
                    let bad = || Reject::field(0x10d, 8, i as u32 + 1);
                    let [work, ci, sn, q, floor] = x.as_struct().ok_or_else(bad)? else { return Err(bad()) };
                    let key =
                        (work.as_b32().ok_or_else(bad)?, ci.as_uint().ok_or_else(bad)?, sn.as_uint().ok_or_else(bad)?);
                    let quantity = q.as_uint().ok_or_else(bad)?;
                    let min = floor.as_uint().ok_or_else(bad)?;
                    if key.0 == ZERO32
                        || !(1..=255).contains(&key.1)
                        || key.2 > u64::MAX as u128
                        || prev.is_some_and(|p| p >= key)
                        || (Some(key.0) == a[1].as_b32() && key.1 == n(3))
                        || !(1..=i64::MAX as u128).contains(&quantity)
                        || key.2 != 0 && quantity != 1
                        || min > MAX
                        || n(1) == 2 && min != 0
                    {
                        return Err(bad());
                    }
                    prev = Some(key);
                }
                if n(9) > i64::MAX as u128 {
                    return Err(invalid(9));
                }
                if n(13) > n(6) || n(1) == 2 && n(13) != 0 {
                    return Err(Reject::field(0x10d, 13, 0));
                }
            } else {
                for (i, bound) in [(2, u64::MAX as u128), (3, MAX)] {
                    if a[i].as_list().is_none_or(|l| l.iter().any(|x| x.as_uint().is_none_or(|v| v > bound))) {
                        return Err(invalid(i as u32 + 1));
                    }
                }
                if n(5) > MAX {
                    return Err(invalid(5));
                }
            }
        }
        0x142d => {
            if n(2) == 0 {
                return Err(invalid(2));
            }
            if !(1..=i64::MAX as u128).contains(&n(3)) {
                return Err(invalid(3));
            }
            if !(1..=MAX / n(3)).contains(&n(4)) {
                return Err(invalid(4));
            }
            let fee = a[7].as_struct().and_then(crate::market_ops::Fee::from_fields).ok_or_else(|| invalid(8))?;
            let gross = n(3) * n(4);
            if crate::market_ops::fee(&fee, gross, n(3) as u64).is_none_or(|v| v > (MAX - gross) / 2) {
                return Err(invalid(4));
            }
            if n(6) > i64::MAX as u128 {
                return Err(invalid(6));
            }
            let mut prev = (0, 0);
            for (i, v) in a[9].as_list().ok_or_else(|| invalid(10))?.iter().enumerate() {
                let err = |code| Reject::field(code, 10, i as u32 + 1);
                let Some([Value::Uint(field), Value::Uint(arg), Value::Uint(lo), Value::Uint(hi)]) = v.as_struct()
                else {
                    return Err(err(0x109));
                };
                if !(1..=6).contains(field) {
                    return Err(err(0x10a));
                }
                if (*field != 6 && *arg != 0)
                    || *arg > 24
                    || (*field, *arg) <= prev
                    || lo > hi
                    || *hi > u64::MAX as u128
                {
                    return Err(err(0x10d));
                }
                prev = (*field, *arg);
            }
        }
        0x142e if n(2) == 0 => return Err(Reject::field(0x10d, 2, 0)),
        0x142e if n(3) > MAX => return Err(invalid(3)),
        0x142f => {
            let mut prev = (0, ZERO32);
            for (i, v) in a[0].as_list().ok_or_else(|| invalid(1))?.iter().enumerate() {
                let err = |code| Reject::field(code, 1, i as u32 + 1);
                let Some([Value::Uint(kind), id]) = v.as_struct() else { return Err(err(0x109)) };
                if !matches!(*kind, 1 | 2) {
                    return Err(err(0x10a));
                }
                let b = id.as_b32().ok_or_else(|| err(0x10d))?;
                if b == ZERO32 || (*kind, b) <= prev {
                    return Err(err(0x10d));
                }
                prev = (*kind, b);
            }
        }
        0x1423 if !(1..=MAX).contains(&n(2)) => return Err(invalid(2)),
        _ => (),
    }
    Ok(())
}

// Up to two complete split lists plus the buyer and seller records.
pub fn op_work(code: u16) -> Option<u64> {
    Some(match code {
        0x1420 => 12000,
        0x1425 => 150000,
        0x1426 => 2_000_000,
        0x1427 => 15700,
        0x1421 => 1_000_000,
        0x1422 => 90000,
        0x1423 => 80000,
        0x1424 => 400000,
        0x1428 | 0x1429 => 120000,
        0x142a => 900000,
        0x142b => 300000,
        0x142c => 1_000_000,
        0x142d => 100000,
        0x142e => 250000,
        0x142f => 800000,
        _ => return None,
    })
}
pub fn state_bytes(code: u16) -> Option<u64> {
    Some(match code {
        0x1420 => 128,
        0x1425 => 4096,
        0x1426 => 65536,
        0x1427 => 0,
        0x1421 => 32768,
        0x1422 => 1024,
        0x1423 => 1024,
        0x1424 => 32768,
        0x1428 | 0x1429 => 2048,
        0x142a => 40960,
        0x142b => 4096,
        0x142c => 32768,
        0x142d => 2048,
        0x142e => 32768,
        0x142f => 8192,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{registry, Reader};
    #[test]
    fn bid_wire_and_fee_bounds() {
        let mut ce = vec![7; 32];
        ce.extend(100u128.to_be_bytes());
        ce.extend([0; 50]);
        let reg = registry();
        let mut r = Reader::new(&ce);
        let mut vals = vec![];
        let mut out = vec![];
        for (_, ty) in fields(0x1423).unwrap() {
            let v = reg.decode(&ty, &mut r).unwrap();
            reg.encode(&ty, &v, &mut out).unwrap();
            vals.push(v)
        }
        assert_eq!(ce, out);
        assert_eq!(validate(0x1423, &Value::Struct(vals.clone())), Ok(()));
        vals[1] = Value::Uint(MAX + 1);
        assert_eq!(validate(0x1423, &Value::Struct(vals.clone())), Err(Reject::field(0x109, 2, 0)));
        vals[1] = Value::Uint(1);
        vals[2] = Value::Struct(vec![Value::b32(&[7; 32]), Value::Uint(1), Value::Uint(0)]);
        assert_eq!(validate(0x1423, &Value::Struct(vals.clone())), Ok(()));
        for (recipient, bps, flat, code) in
            [(ZERO32, 1, 0, 0x10d), (ZERO32, 0, 1, 0x10d), ([7; 32], 10_001, 0, 0x109), ([7; 32], 0, MAX + 1, 0x109)]
        {
            vals[2] = Value::Struct(vec![Value::b32(&recipient), Value::Uint(bps), Value::Uint(flat)]);
            assert_eq!(validate(0x1423, &Value::Struct(vals.clone())), Err(Reject::field(code, 3, 0)));
        }
        vals[2] = Value::Struct(vec![Value::b32(&[7; 32]), Value::Uint(10_000), Value::Uint(MAX)]);
        assert_eq!(validate(0x1423, &Value::Struct(vals)), Ok(()));
        assert!(fields(0x141f).is_none());
    }

    #[test]
    fn active_market_version_only() {
        let body = Value::Struct(vec![Value::b32(&[1; 32])]);
        let mut r = Rules::market_preview(ZERO32);
        for v in 18..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.version = v;
            for h in 18..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                let header = TxHeader { rule_version: h, key_type: 1, ..Default::default() };
                assert_eq!(check(0x1424, &body, &header, &r).is_ok(), v == h && v >= 19);
            }
        }
    }
}
