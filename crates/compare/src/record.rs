//! Both sides as comparable records, and the field comparison (P38 §2.4).
//!
//! Ours come from the TDH v1.4 snapshot (`tdh_core::snapshot::CycleOutput`),
//! the live side from a parsed upload. Records align by key: an identity by
//! its P26 §6.5 key (lowercase members, sorted, joined with `-`, the form
//! the backend's `consolidation_key` uses), a wallet by its lowercase
//! address.

use crate::fields::Field;
use crate::number::Decimal;
use crate::upload::{collection_index, UploadRow, COLLECTIONS};
use commit::abi::Abi;
use commit::B32;
use std::collections::BTreeMap;
use tdh_core::eligibility::Eligibility;
use tdh_core::scores::Record;
use tdh_core::types::{token_label, Address, TokenKey};

/// Identity or wallet level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Identity,
    Wallet,
}

impl Level {
    /// `ShadowDiff`'s subject byte: 1 wallet, 2 identity (P38 §2.7).
    pub fn subject(&self) -> u8 {
        match self {
            Level::Wallet => 1,
            Level::Identity => 2,
        }
    }
}

/// One token's compared values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmpToken {
    pub balance: u64,
    pub raw: u64,
    /// The token's base (`tdh` in the upload).
    pub base: u64,
    /// The rate (`hodl_rate`), canonical decimal.
    pub rate: Decimal,
}

/// One record's compared values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmpRecord {
    pub boost: Decimal,
    pub boosted_tdh: u64,
    pub tdh: u64,
    /// Final TDH per collection, indexed as [`COLLECTIONS`].
    pub boosted: [u64; 3],
    /// Members, ascending.
    pub wallets: Vec<Address>,
    pub tokens: BTreeMap<TokenKey, CmpToken>,
}

fn u64_of(v: u128) -> u64 {
    // TDH v1.4 values are below 2^53 (P26 §8.7).
    u64::try_from(v).unwrap_or(u64::MAX)
}

impl CmpRecord {
    /// Our record, with token rates from the cycle's eligibility.
    pub fn from_ours(r: &Record, elig: &Eligibility) -> CmpRecord {
        let mut boosted = [0u64; 3];
        for (k, f) in &r.token_finals {
            boosted[collection_index(k.0)] += u64_of(*f);
        }
        let tokens = r
            .tokens
            .iter()
            .map(|(k, v)| {
                let rate = elig.rates.get(k).map(|c| Decimal::from_hundredths(u64_of(*c)));
                (
                    *k,
                    CmpToken {
                        balance: u64_of(v.balance),
                        raw: u64_of(v.raw),
                        base: u64_of(v.base),
                        // A held token always has a rate (P26 §5.2 makes the
                        // input invalid otherwise).
                        rate: rate.unwrap_or(Decimal { units: 0, scale: 0 }),
                    },
                )
            })
            .collect();
        let mut wallets = r.wallets.clone();
        wallets.sort();
        CmpRecord {
            boost: Decimal::from_hundredths(u64_of(r.beta)),
            boosted_tdh: u64_of(r.final_tdh),
            tdh: u64_of(r.base),
            boosted,
            wallets,
            tokens,
        }
    }

    /// A live row.
    pub fn from_live(row: &UploadRow) -> CmpRecord {
        let wallets = match &row.key {
            crate::upload::RowKey::Identity { wallets, .. } => wallets.clone(),
            crate::upload::RowKey::Wallet(a) => vec![*a],
        };
        let mut tokens = BTreeMap::new();
        for (i, list) in row.tokens.iter().enumerate() {
            for t in list {
                tokens.insert(
                    (COLLECTIONS[i], t.id),
                    CmpToken { balance: t.balance, raw: t.tdh_raw, base: t.tdh, rate: t.hodl_rate },
                );
            }
        }
        CmpRecord {
            boost: row.boost,
            boosted_tdh: row.boosted_tdh,
            tdh: row.tdh,
            boosted: [row.sums[0].boosted, row.sums[1].boosted, row.sums[2].boosted],
            wallets,
            tokens,
        }
    }
}

/// A compared value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldValue {
    Absent,
    Int(u64),
    Dec(Decimal),
    Wallets(Vec<Address>),
}

impl FieldValue {
    /// The exact `int64` of a `ShadowDiff` leaf and the decimal scale it is
    /// in: an integer as it is (scale 0; compared integers are below `2^53`);
    /// a decimal as its `units` at its own `scale` (below `10^17`,
    /// [`crate::number::parse_decimal`]), so `3.94` is `(394, 2)` and `3.945`
    /// is `(3945, 3)`; a wallet list as its member count, the lists
    /// themselves going into the leaf key; absent as `(0, 0)`. Nothing is
    /// rounded: the leaf's key commits to both scales and to which sides are
    /// present (`report` module documentation).
    pub fn leaf_value(&self) -> (i64, u8) {
        match self {
            FieldValue::Int(v) => (i64::try_from(*v).unwrap_or(i64::MAX), 0),
            FieldValue::Dec(d) => (i64::try_from(d.units).unwrap_or(i64::MAX), d.scale),
            FieldValue::Wallets(w) => (w.len() as i64, 0),
            FieldValue::Absent => (0, 0),
        }
    }

    pub fn is_present(&self) -> bool {
        !matches!(self, FieldValue::Absent)
    }

    /// The wallet list's identity key commitment (P28 `cid`), or zero.
    pub fn wallets_word(&self) -> B32 {
        match self {
            FieldValue::Wallets(w) => commit::tdh::cid(w).unwrap_or([0; 32]),
            _ => [0; 32],
        }
    }
}

/// A digest of every compared field of a record (P38 §2.4), per token
/// included, which classification notes bind to:
/// `keccak256(abi.encode(...))` under the tag `6529.CompareRecord.v1` of
/// the level's subject byte; `boost` units and scale; `boosted_tdh`;
/// `tdh`; the three per-collection finals; the member count and each
/// member address, ascending; the token count and, per token in key order,
/// its collection index, id, `balance`, `tdh__raw`, `tdh` and `hodl_rate`
/// units and scale.
pub fn record_digest(level: Level, r: &CmpRecord) -> B32 {
    let mut a = Abi::tagged("6529.CompareRecord.v1")
        .uint(level.subject() as u64)
        .uint(r.boost.units)
        .uint(r.boost.scale as u64)
        .uint(r.boosted_tdh)
        .uint(r.tdh)
        .uint(r.boosted[0])
        .uint(r.boosted[1])
        .uint(r.boosted[2])
        .uint(r.wallets.len() as u64);
    for w in &r.wallets {
        a = a.address(w);
    }
    a = a.uint(r.tokens.len() as u64);
    for (k, t) in &r.tokens {
        a = a
            .uint(collection_index(k.0) as u64)
            .uint256(&k.1 .0)
            .uint(t.balance)
            .uint(t.raw)
            .uint(t.base)
            .uint(t.rate.units)
            .uint(t.rate.scale as u64);
    }
    a.hash()
}

impl std::fmt::Display for FieldValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FieldValue::Absent => f.write_str("absent"),
            FieldValue::Int(v) => write!(f, "{}", v),
            FieldValue::Dec(d) => write!(f, "{}", d),
            FieldValue::Wallets(w) => {
                write!(f, "[{}]", w.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(","))
            }
        }
    }
}

/// One differing field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldDiff {
    pub field: Field,
    /// The token, for a token field.
    pub token: Option<TokenKey>,
    pub ours: FieldValue,
    pub live: FieldValue,
}

impl std::fmt::Display for FieldDiff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(t) = &self.token {
            write!(f, "{} {}: ours {}, live {}", token_label(t), self.field, self.ours, self.live)
        } else {
            write!(f, "{}: ours {}, live {}", self.field, self.ours, self.live)
        }
    }
}

/// Per-field counts of comparisons and differences, per level.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldCounts(pub BTreeMap<(Level, Field), (u64, u64)>);

impl FieldCounts {
    fn add(&mut self, level: Level, field: Field, differs: bool) {
        let e = self.0.entry((level, field)).or_insert((0, 0));
        e.0 += 1;
        if differs {
            e.1 += 1;
        }
    }
}

struct Differ<'c> {
    level: Level,
    counts: &'c mut FieldCounts,
    out: Vec<FieldDiff>,
}

impl Differ<'_> {
    fn cmp(&mut self, field: Field, token: Option<TokenKey>, ours: FieldValue, live: FieldValue) {
        let differs = ours != live;
        self.counts.add(self.level, field, differs);
        if differs {
            self.out.push(FieldDiff { field, token, ours, live });
        }
    }
}

/// Compare one record present on both sides; counts every comparison.
pub fn diff_records(level: Level, ours: &CmpRecord, live: &CmpRecord, counts: &mut FieldCounts) -> Vec<FieldDiff> {
    counts.add(level, Field::Record, false);
    let mut d = Differ { level, counts, out: Vec::new() };
    d.cmp(Field::Boost, None, FieldValue::Dec(ours.boost), FieldValue::Dec(live.boost));
    d.cmp(Field::BoostedTdh, None, FieldValue::Int(ours.boosted_tdh), FieldValue::Int(live.boosted_tdh));
    d.cmp(Field::Tdh, None, FieldValue::Int(ours.tdh), FieldValue::Int(live.tdh));
    let per = [Field::BoostedMemesTdh, Field::BoostedGradientsTdh, Field::BoostedNextgenTdh];
    for (i, field) in per.into_iter().enumerate() {
        d.cmp(field, None, FieldValue::Int(ours.boosted[i]), FieldValue::Int(live.boosted[i]));
    }
    if level == Level::Identity {
        d.cmp(
            Field::Wallets,
            None,
            FieldValue::Wallets(ours.wallets.clone()),
            FieldValue::Wallets(live.wallets.clone()),
        );
    }
    let keys: std::collections::BTreeSet<&TokenKey> = ours.tokens.keys().chain(live.tokens.keys()).collect();
    for k in keys {
        match (ours.tokens.get(k), live.tokens.get(k)) {
            (Some(o), Some(l)) => {
                // Listed on both sides: the id itself agrees.
                d.counts.add(level, Field::TokenId, false);
                d.cmp(Field::TokenBalance, Some(*k), FieldValue::Int(o.balance), FieldValue::Int(l.balance));
                d.cmp(Field::TokenRaw, Some(*k), FieldValue::Int(o.raw), FieldValue::Int(l.raw));
                d.cmp(Field::TokenTdh, Some(*k), FieldValue::Int(o.base), FieldValue::Int(l.base));
                d.cmp(Field::TokenHodlRate, Some(*k), FieldValue::Dec(o.rate), FieldValue::Dec(l.rate));
            }
            (o, l) => {
                let v = |t: Option<&CmpToken>| t.map(|t| FieldValue::Int(t.balance)).unwrap_or(FieldValue::Absent);
                d.cmp(Field::TokenId, Some(*k), v(o), v(l));
            }
        }
    }
    d.out
}

/// Count a record present on one side only.
pub fn count_presence(level: Level, counts: &mut FieldCounts) {
    counts.add(level, Field::Record, true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdh_core::bignum::U256;
    use tdh_core::types::Collection;

    fn rec() -> CmpRecord {
        let mut tokens = BTreeMap::new();
        tokens.insert(
            (Collection::Memes, U256::from_u128(1)),
            CmpToken { balance: 2, raw: 110, base: 433, rate: Decimal { units: 394, scale: 2 } },
        );
        CmpRecord {
            boost: Decimal { units: 1, scale: 0 },
            boosted_tdh: 433,
            tdh: 433,
            boosted: [433, 0, 0],
            wallets: vec![Address([1; 20])],
            tokens,
        }
    }

    #[test]
    fn equal_records_count_but_do_not_differ() {
        let mut c = FieldCounts::default();
        assert!(diff_records(Level::Identity, &rec(), &rec(), &mut c).is_empty());
        assert_eq!(c.0[&(Level::Identity, Field::TokenHodlRate)], (1, 0));
        assert_eq!(c.0[&(Level::Identity, Field::Wallets)], (1, 0));
        assert!(!c.0.contains_key(&(Level::Wallet, Field::Wallets)));
    }

    /// Review probe `leaf_encoding_hides_a_rate_difference`: 3.94 and 3.945
    /// encoded as the same int64. The encoding is exact now.
    #[test]
    fn leaf_values_keep_every_decimal() {
        let a = FieldValue::Dec(Decimal { units: 394, scale: 2 });
        let b = FieldValue::Dec(Decimal { units: 3945, scale: 3 });
        assert_ne!(a.leaf_value(), b.leaf_value());
        assert_eq!(FieldValue::Int(7).leaf_value(), (7, 0));
        assert_eq!(FieldValue::Absent.leaf_value(), (0, 0));
        assert!(!FieldValue::Absent.is_present() && FieldValue::Int(0).is_present());
    }

    /// Every field the digest covers, changed alone, changes it. Decimals
    /// are changed in their units and in their scale separately (verifier
    /// mutant `X digest omits the rate`: a test that changed both at once
    /// let the rate's units drop out of the digest).
    #[test]
    fn digests_cover_every_field() {
        let a = rec();
        let d = record_digest(Level::Identity, &a);
        assert_eq!(d, record_digest(Level::Identity, &rec()));
        assert_ne!(d, record_digest(Level::Wallet, &a));
        type Change = fn(&mut CmpRecord);
        let changes: [(&str, Change); 15] = [
            ("boost units", |r| r.boost.units += 1),
            ("boost scale", |r| r.boost.scale += 1),
            ("boosted_tdh", |r| r.boosted_tdh += 1),
            ("tdh", |r| r.tdh += 1),
            ("boosted memes", |r| r.boosted[0] += 1),
            ("boosted gradients", |r| r.boosted[1] += 1),
            ("boosted nextgen", |r| r.boosted[2] += 1),
            ("a member", |r| r.wallets[0] = Address([2; 20])),
            ("another member", |r| r.wallets.push(Address([2; 20]))),
            ("token balance", |r| r.tokens.values_mut().next().unwrap().balance += 1),
            ("token raw", |r| r.tokens.values_mut().next().unwrap().raw += 1),
            ("token base", |r| r.tokens.values_mut().next().unwrap().base += 1),
            // 3.94 to 3.95: the same scale.
            ("rate units", |r| r.tokens.values_mut().next().unwrap().rate.units += 1),
            // 3.94 to 0.394: the same units.
            ("rate scale", |r| r.tokens.values_mut().next().unwrap().rate.scale += 1),
            ("token id", |r| {
                let (k, v) = r.tokens.pop_first().unwrap();
                r.tokens.insert((k.0, U256::from_u128(2)), v);
            }),
        ];
        for (what, change) in changes {
            let mut b = rec();
            change(&mut b);
            assert_ne!(b, a, "{}", what);
            assert_ne!(d, record_digest(Level::Identity, &b), "{} is not in the digest", what);
        }
        // The collection of a token, and a token more.
        let mut b = rec();
        let (k, v) = b.tokens.pop_first().unwrap();
        b.tokens.insert((Collection::Gradients, k.1), v);
        assert_ne!(d, record_digest(Level::Identity, &b));
        let mut b = rec();
        b.tokens.insert(
            (Collection::Memes, U256::from_u128(9)),
            CmpToken { balance: 0, raw: 0, base: 0, rate: Decimal { units: 0, scale: 0 } },
        );
        assert_ne!(d, record_digest(Level::Identity, &b));
    }

    #[test]
    fn every_field_is_exact() {
        let a = rec();
        let mut b = rec();
        b.boosted_tdh += 1;
        b.boost = Decimal { units: 101, scale: 2 };
        let t = b.tokens.values_mut().next().unwrap();
        t.balance = 3;
        t.rate = Decimal { units: 3945, scale: 3 };
        b.tokens.insert(
            (Collection::Gradients, U256::from_u128(7)),
            CmpToken { balance: 1, raw: 1, base: 39, rate: Decimal { units: 3902, scale: 2 } },
        );
        let mut c = FieldCounts::default();
        let d = diff_records(Level::Wallet, &a, &b, &mut c);
        let fields: Vec<Field> = d.iter().map(|x| x.field).collect();
        assert_eq!(
            fields,
            vec![Field::Boost, Field::BoostedTdh, Field::TokenBalance, Field::TokenHodlRate, Field::TokenId]
        );
        assert_eq!(c.0[&(Level::Wallet, Field::TokenId)], (2, 1));
        assert_eq!(d[4].ours, FieldValue::Absent);
        assert_eq!(d[3].ours.leaf_value(), (394, 2));
        assert_eq!(d[3].live.leaf_value(), (3945, 3));
        assert!(d[3].to_string().contains("memes#1 token.hodl_rate: ours 3.94, live 3.945"));
    }
}
