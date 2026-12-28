//! WORK_CREATE version 2. Keep the original seventeen fields and their
//! checks. Powers gain the index of the party in the signed declaration.
use crate::{
    codes::{self, Reject},
    hash::{B32, ZERO32},
    header::TxHeader,
    nft_ops::{self as nft, Open, WorkCreate},
    rules::Rules,
    schema::{registry, Fields, Ty, Value},
    wave_ops::{body, BodyField},
};

pub(super) fn types() -> [(&'static str, Fields); 2] {
    use Ty::{BytesN, Int, Uint};
    [
        ("NftPowerTerm", vec![("power", Uint(8)), ("holder", Uint(8)), ("rule", Uint(8)), ("party", Uint(8))]),
        (
            "NftPartyIn",
            vec![
                ("kind", Uint(8)),
                ("flags", Uint(8)),
                ("ref", BytesN(32)),
                ("classIndex", Uint(8)),
                ("serial", Uint(64)),
                ("a", Uint(16)),
                ("b", Uint(16)),
                ("ms", Uint(64)),
                ("minScore", Int(64)),
            ],
        ),
    ]
}

pub fn work_fields() -> Fields {
    use Ty::{List, Set, Struct, Uint};
    let mut f = registry().fields("WorkCreateBody").expect("the original work fields").clone();
    f[11] = ("powers", Set(Box::new(Struct("NftPowerTerm")), nft::MAX_POWERS_CE));
    f.extend([("profile", Uint(8)), ("features", Uint(32)), ("parties", List(Box::new(Struct("NftPartyIn")), 16))]);
    f
}

body! {
    /// A party at creation. Changes, if permitted, start with no pending act.
    PartyIn {
        kind:u8 = "kind",
        flags:u8 = "flags",
        reference:B32 = "ref",
        class_index:u8 = "classIndex",
        serial:u64 = "serial",
        a:u16 = "a",
        b:u16 = "b",
        ms:u64 = "ms",
        min_score:i64 = "minScore",
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub common: WorkCreate,
    pub party_indices: Vec<u8>,
    pub profile: u8,
    pub features: u32,
    pub parties: Vec<PartyIn>,
}

impl Declaration {
    pub fn has_terms(&self) -> bool {
        self.profile > 1 || self.features != 0 || !self.parties.is_empty()
    }
}

fn pair(power: u8, holder: u8) -> bool {
    match power {
        1 | 2 | 4 | 5 => matches!(holder, 1 | 2 | 3 | 5 | 6 | 8 | 9),
        6 => matches!(holder, 1..=6 | 8 | 9),
        7 | 8 => matches!(holder, 1 | 2),
        9 | 10 => matches!(holder, 1..=9),
        11 => holder == 7,
        12 => matches!(holder, 1 | 2 | 3 | 5 | 8 | 9),
        13 => matches!(holder, 1 | 2 | 3 | 8 | 9),
        _ => false,
    }
}

fn matches_party(holder: u8, index: u8, parties: &[PartyIn]) -> bool {
    let expected = match holder {
        1 | 2 | 4 | 7 => return index == 0,
        3 => 3,
        5 => 2,
        6 => 6,
        8 => 5,
        9 => 1,
        _ => return false,
    };
    index.checked_sub(1).and_then(|i| parties.get(usize::from(i))).is_some_and(|p| p.kind == expected)
}

fn legal_party(p: &PartyIn) -> bool {
    let replaceable = matches!(p.kind, 1 | 2 | 3 | 10);
    if p.flags & !u8::from(replaceable) != 0 {
        return false;
    }
    // Begin with exactly the shared fields. Copy only the fields the kind
    // may use, then compare the complete declaration, including zeroes.
    let mut allowed = PartyIn { kind: p.kind, flags: p.flags, ..PartyIn::default() };
    if matches!(p.kind, 1 | 2 | 3 | 7 | 8 | 10) {
        if p.reference == ZERO32 {
            return false;
        }
        allowed.reference = p.reference;
    }
    if matches!(p.kind, 5 | 6 | 9) {
        if p.class_index == 0 {
            return false;
        }
        allowed.class_index = p.class_index;
    }
    match p.kind {
        1 | 2 | 4 | 9 => {}
        3 => {
            if !(1..=16).contains(&p.a) || p.min_score < 1 {
                return false;
            }
            allowed.a = p.a;
            allowed.min_score = p.min_score;
        }
        5 => {
            if !(5001..=10_000).contains(&p.a) || p.b > 10_000 || p.ms == 0 {
                return false;
            }
            allowed.serial = p.serial;
            allowed.a = p.a;
            allowed.b = p.b;
            allowed.ms = p.ms;
        }
        6 => {
            if p.serial == 0 {
                return false;
            }
            allowed.serial = p.serial;
        }
        7 => {
            if p.reference[..31] != [0; 31] {
                return false;
            }
        }
        10 => {
            if p.a == 0 && p.b == 0 {
                return false;
            }
            allowed.a = p.a;
            allowed.b = p.b;
        }
        _ => return false,
    }
    *p == allowed
}

fn features_ok(d: &Declaration) -> bool {
    let o = &d.common;
    let mask = if d.has_terms() { d.features } else { 0x03ff };
    let on = |bit: u8| mask & (1 << bit) != 0;
    let power = |k| o.powers.iter().any(|p| p.power == k);
    mask < (1 << 14)
        && (on(1) || !power(7))
        && (on(4) || (o.rights.grants == 0 && o.rights.widen_mask == 0 && !power(8)))
        && (on(5) || ((o.conservation_tier == 3 || o.collection_id != ZERO32) && o.floor == 0))
        && (on(7) || (o.mutability != nft::mutability::PROPOSE && !power(4)))
        && (on(9) || o.no_export != 0)
        && (on(13) || !(9..=11).any(power))
}

pub fn decode_work(body: &Value, r: &Rules) -> Result<Declaration, Reject> {
    let bad = |f, i| Reject::field(codes::FIELD_RULE, f, i);
    let f = body.as_struct().filter(|v| v.len() == 20).ok_or_else(|| bad(0, 0))?;
    let mut common = f[..17].to_vec();
    let mut party_indices = Vec::new();
    let mut powers = Vec::new();
    for (i, term) in f[11].as_list().ok_or_else(|| bad(12, 0))?.iter().enumerate() {
        let error = || bad(12, i as u32 + 1);
        let args = term.as_struct().filter(|t| t.len() == 4).ok_or_else(error)?;
        powers.push(Value::Struct(args[..3].to_vec()));
        party_indices.push(u8::from_value(&args[3]).ok_or_else(error)?);
    }
    common[11] = Value::List(powers);
    let common = WorkCreate::from_fields(&common).ok_or_else(|| bad(0, 0))?;
    let mut values = Open {
        powers: &[1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        power_holders: &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        ..*Open::of(r)
    };
    // NF7.3 opens this label only in the signed version 2 declaration.
    if common.mutability == nft::mutability::ATTESTED && crate::actions::active(r) {
        values.mutabilities = &[nft::mutability::ATTESTED];
    }
    nft::check_work_create_in(&common, r, &values)?;
    let list = f[19].as_list().ok_or_else(|| bad(20, 0))?;
    if list.len() > usize::from(crate::actions::nft_limits::limits(r).parties) {
        return Err(Reject::field(codes::FIELD_BOUND, 20, 0));
    }
    let parties = list
        .iter()
        .enumerate()
        .map(|(i, v)| PartyIn::from_value(v).ok_or_else(|| bad(20, i as u32 + 1)))
        .collect::<Result<Vec<_>, _>>()?;
    for (i, (term, index)) in common.powers.iter().zip(&party_indices).enumerate() {
        if !pair(term.power, term.holder) || !matches_party(term.holder, *index, &parties) {
            return Err(bad(12, i as u32 + 1));
        }
    }
    let profile = u8::from_value(&f[17]).ok_or_else(|| bad(18, 0))?;
    if profile > 8 {
        return Err(Reject::field(codes::BAD_ENUM, 18, 0));
    }
    let features = u32::from_value(&f[18]).ok_or_else(|| bad(19, 0))?;
    let d = Declaration { common, party_indices, profile: profile.max(1), features, parties };
    if !features_ok(&d) {
        return Err(bad(19, 0));
    }
    for (i, p) in d.parties.iter().enumerate() {
        // Jury authority requires a final Ruling. No such record is present.
        if !matches!(p.kind, 1..=7 | 9 | 10) {
            return Err(Reject::field(codes::BAD_ENUM, 20, i as u32 + 1));
        }
        if !legal_party(p) || (p.kind == 4 && d.parties[..i].iter().any(|q| q.kind == 4)) {
            return Err(bad(20, i as u32 + 1));
        }
    }
    Ok(d)
}

pub fn check_work(body: &Value, _h: &TxHeader, r: &Rules) -> Result<(), Reject> {
    decode_work(body, r).map(|_| ())
}
