//! Operations on works that require the complete registered action set.
use crate::{
    codes::{self, Reject},
    header::TxHeader,
    rules::Rules,
    schema::{Fields, Value},
};

pub mod authority;
pub mod binding;
pub mod classes;
pub mod court;
pub mod fund;
pub mod machine;
pub mod roles;

pub const DIRECT: &[u16] = &[
    0x1801, 0x1802, 0x1803, 0x1804, 0x1805, 0x1806, 0x1807, 0x1808, 0x1809, 0x1840, 0x1841, 0x1842, 0x1843, 0x1844,
    0x1845, 0x1846, 0x1847, 0x1848, 0x1849, 0x184a, 0x184b, 0x1880, 0x1881, 0x1882, 0x1883, 0x1884, 0x1885, 0x1886,
    0x1887, 0x1888, 0x1889, 0x188a, 0x188b, 0x188c, 0x188d, 0x188e,
];

pub(crate) fn nested() -> Vec<(&'static str, Fields)> {
    let mut v = authority::nested();
    v.extend(roles::nested());
    v.extend(court::nested());
    v.extend(fund::nested());
    v
}
pub fn fields(code: u16) -> Option<Fields> {
    match code {
        0x1801..=0x1809 => roles::fields(code),
        0x1840..=0x184b => court::fields(code),
        0x1880..=0x188e => fund::fields(code),
        _ => None,
    }
}
pub fn bounds(code: u16) -> Option<(u64, u64)> {
    match code {
        0x1801..=0x1809 => roles::bounds(code),
        0x1840..=0x184b => court::bounds(code),
        0x1880..=0x188e => fund::bounds(code),
        _ => None,
    }
}
pub(crate) fn check(code: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    match code {
        0x1801..=0x1809 => roles::check(code, body, h, r),
        0x1840..=0x184b => court::check(code, body, h, r),
        0x1880..=0x188e => fund::check(code, body, h, r),
        _ => Err(Reject::new(codes::UNKNOWN_OP)),
    }
}

/// The existing class declaration has 41 fields. Its 75-field extension
/// gets a distinct version so that earlier signatures keep their meaning.
pub const VERSIONS: &[(u16, u16)] = &[
    (0x0604, 2),
    (0x1406, 2),
    (0x1407, 2),
    (0x1408, 2),
    (0x140b, 2),
    (0x1410, 2),
    (0x1411, 3),
    (0x1412, 2),
    (0x1415, 3),
    (0x1431, 2),
    (0x1432, 2),
    (0x1437, 2),
    (0x1446, 2),
    (0x1452, 2),
    (0x1454, 2),
];

pub fn version_fields(code: u16) -> Option<Fields> {
    match code {
        0x0604 => {
            let mut fields = crate::schema::registry().fields("SubmissionCreateBody")?.clone();
            fields.push(("actHash", crate::schema::Ty::BytesN(32)));
            Some(fields)
        }
        0x1407 => Some(authority::work_fields()),
        0x1408 => {
            let mut f = crate::schema::registry().fields("NftMintBody")?.clone();
            f.push(("auth", crate::schema::Ty::Struct("NftAuth")));
            Some(f)
        }
        0x1410 => {
            let mut f = crate::schema::registry().fields("CreatorAcceptBody")?.clone();
            f.push(("draftHash", crate::schema::Ty::BytesN(32)));
            Some(f)
        }
        0x1411 | 0x1412 | 0x1415 => classes::fields(code),
        0x1431 | 0x1432 => machine::fields(code),
        0x1446 => binding::fields(code),
        0x1406 | 0x140b | 0x1437 => authority::office::fields(code),
        0x1452 | 0x1454 => fund::fields(code),
        _ => None,
    }
}
pub fn version_bounds(code: u16) -> Option<(u64, u64)> {
    match code {
        // Same reads as the original submission and one more word in the Entry.
        0x0604 => Some((crate::work::row7_op_work(code)?, 32)),
        0x1407 => Some((crate::work::nft::WORK_CREATE, 16384)),
        0x1408 => Some((crate::work::nft::MINT, 32768)),
        0x1410 => Some((crate::work::nft::CREATOR_ACCEPT, 1024)),
        0x1411 | 0x1412 | 0x1415 => classes::bounds(code),
        0x1431 | 0x1432 => machine::bounds(code),
        0x1446 => binding::bounds(code),
        0x1406 | 0x140b | 0x1437 => authority::office::bounds(code),
        0x1452 | 0x1454 => fund::bounds(code),
        _ => None,
    }
}
/// The original four fields and the exact act voters see. A zero act
/// marks an ordinary entry and cannot authorize anything.
pub fn submission(body: &Value) -> Option<(crate::wave_ops::SubmissionCreate, crate::hash::B32)> {
    let (act, common) = body.as_struct()?.split_last()?;
    Some((crate::wave_ops::SubmissionCreate::from_fields(common)?, act.as_b32()?))
}
pub fn acceptance(body: &Value) -> Option<(crate::nft_ops::CreatorAccept, crate::hash::B32)> {
    let f = body.as_struct()?;
    if f.len() != 6 {
        return None;
    }
    let common = Value::Struct(f[..5].to_vec());
    match crate::ops::Op::from_value(0x1410, &common)? {
        crate::ops::Op::CreatorAccept(o) => Some((o, f[5].as_b32()?)),
        _ => None,
    }
}
pub fn mint(body: &Value) -> Option<crate::nft_ops::NftMint> {
    let f = body.as_struct()?;
    if f.len() != 7 {
        return None;
    }
    let common = Value::Struct(f[..6].to_vec());
    match crate::ops::Op::from_value(0x1408, &common)? {
        crate::ops::Op::NftMint(o) => Some(o),
        _ => None,
    }
}
pub(crate) fn check_version(code: u16, version: u16, body: &Value, h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    use crate::hash::{word_address, ZERO32};
    if !VERSIONS.contains(&(code, version))
        || !r.accepts_op(code, version)
        || h.rule_version != r.version
        || !crate::actions::active(r)
    {
        return Err(Reject::new(codes::UNKNOWN_VERSION));
    }
    if h.key_type != 1
        || h.auth_ref != ZERO32
        || h.principal == ZERO32
        || h.key_id == ZERO32
        || word_address(&h.key_id).is_none()
    {
        return Err(Reject::new(codes::WALLET_ONLY_OP));
    }
    if h.fee_mode != 3 || h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    match code {
        0x0604 => {
            let (o, _) = submission(body).ok_or_else(|| Reject::new(codes::MALFORMED))?;
            crate::decision_ops::check_submission_create(&o)
        }
        0x1407 => authority::check_work(body, h, r),
        0x1408 => {
            let o = mint(body).ok_or_else(|| Reject::new(codes::MALFORMED))?;
            crate::nft_ops::check_mint(&o, r)?;
            authority::from_body(body, 7).map(|_| ())
        }
        0x1410 => {
            let (o, digest) = acceptance(body).ok_or_else(|| Reject::new(codes::MALFORMED))?;
            crate::nft_ops::check_creator_accept(&o)?;
            if digest == ZERO32 {
                return Err(Reject::field(codes::FIELD_RULE, 6, 0));
            }
            Ok(())
        }
        0x1411 | 0x1412 | 0x1415 => classes::check(code, body, h, r),
        0x1431 | 0x1432 => machine::check(code, body, h, r),
        0x1446 => binding::check(code, body, h, r),
        0x1406 | 0x140b | 0x1437 => authority::office::check(code, body, h, r),
        0x1452 | 0x1454 => fund::check(code, body, h, r),
        _ => Err(Reject::new(codes::UNKNOWN_VERSION)),
    }
}

/// Reserve the most expensive approval path only where an approval is possible.
/// The executor meters the work of the supplied authorization itself.
pub(crate) fn admission_extra(code: u16, v: &Value, rules: &Rules) -> Option<u64> {
    let fields = version_fields(code).or_else(|| fields(code))?;
    let extra = if code == 0x1408 {
        // A mint has one authorization at field seven. Its kind and the
        // signature count are already fixed in the signed body. A personal
        // mint cannot attempt 32 recoveries. Allow both the maximal work
        // and unit readings, court and party resolution, plus a group test
        // with its 67,000 base. A set instead pays for the work reading,
        // court, the set lookup and each supplied member, including failures.
        let a = authority::from_body(v, 7).ok()?;
        match a.kind {
            2 => 270_000 + 91_500 * a.approvals.len() as u64,
            _ => 660_000 + crate::work::membership_worst(rules).0,
        }
    } else if fields.iter().any(|(_, ty)| matches!(ty, crate::schema::Ty::Struct("NftAuth"))) {
        2_943_000
    } else {
        0u64
    };
    let variable = match code {
        0x0604 => crate::work::membership_worst(rules).0,
        0x1407 => {
            let d = authority::decode_work(v, rules).ok()?;
            let terms = 1_000 * d.parties.len() as u64;
            let common = crate::ops::Op::WorkCreate(Box::new(d.common));
            crate::work::nft::admission_extra(&common, rules).checked_add(terms)?
        }
        0x1408 => crate::work::nft::admission_extra(&crate::ops::Op::NftMint(mint(v)?), rules),
        0x1410 => {
            let (o, _) = acceptance(v)?;
            let cost = crate::work::nft::admission_extra(&crate::ops::Op::CreatorAccept(o), rules);
            // Seven class commitments plus final acceptance checks, up to
            // three leaves for each account, and the fixed work records.
            cost.checked_add(draft_extra(rules.max_work_classes, u8::MAX) + 16_000)?
        }
        0x1431 | 0x1432 => machine::admission_extra(code, v, rules)?,
        0x1406 | 0x140b | 0x1437 => authority::office::admission_extra(code, v, rules)?,
        0x1452..=0x1454 | 0x1880..=0x188e => fund::admission_extra(code, v),
        0x1801..=0x1809 => roles::bounds(code)?.0.checked_sub(roles::nominal(code)?)?,
        0x1845 | 0x1849 => court::admission_extra(code, v).0,
        _ => 0,
    };
    extra.checked_add(variable)
}

pub fn draft_extra(classes: u8, accounts: u8) -> u64 {
    (13 * u64::from(classes) + 3 * u64::from(accounts) + 22) * 1_000
}
