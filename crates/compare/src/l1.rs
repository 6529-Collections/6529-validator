//! L1: recompute a live record from its own per-token inputs (P38 §3.3.3,
//! layer 1 of the P26 replay, `vectors/tdh/compare.py arithmetic`).
//!
//! Inputs are taken from the upload as given: each token's `balance`,
//! `days_held_per_edition`, `tdh__raw` and `hodl_rate`, and the record's
//! `boost`. The findings:
//!
//! - **Structural**: a rate or boost with more than two decimals; day lists
//!   that do not sum to `tdh__raw`, list more copies than `balance`, or
//!   hold a zero-day entry; a token with zero balance; a `base * beta` of
//!   `2^53` or more (§8.7); record columns (`tdh`, `tdh__raw`, `<c>_tdh`,
//!   `<c>_tdh__raw`, `boosted_tdh`) that are not the sums of the record's
//!   own values; an identity token whose `tdh`, `balance` or `tdh__raw` is
//!   not the sum over its wallets in the wallet upload (§7.3). The record
//!   follows no P26 rule: class D.
//! - **Arithmetic**: with our P26 §8 port (`tdh_core::arith`), a wallet
//!   token whose `tdh` is not `BASE(hodl_rate, tdh__raw)` (§8.2), or a
//!   collection whose `boosted_<c>_tdh` is not the sum of `FINAL(tdh,
//!   boost)` (§8.4). P38 makes this class C (TDH v1.4 keeps the live
//!   arithmetic, T8: DEV-14, DEV-15), or D if live uses a rule outside P26
//!   §8. The node tells the two apart with an independently written
//!   implementation ([`ReferenceArithmetic`], D125's second implementation
//!   or the Python reference): if it reproduces the live values where ours
//!   does not, the defect is ours (C); if nothing reproduces them, live
//!   follows a rule outside P26 §8 (D). Without a reference, D. A corrupted
//!   or one-unit-mutated live file is therefore class D, as P38's X11
//!   expects.
//! - **Input** (diagnostic): the `boost` is not P26 §8.3's beta of the
//!   record's own balances under our eligibility and seasons. The
//!   arithmetic holds; an input (eligibility, seasons) differs, which L2
//!   would substitute.
//!
//! A record with no structural or arithmetic finding is consistent: its
//! difference from ours lies in its inputs, which L1 does not explain.

use crate::record::Level;
use crate::upload::{UploadRow, COLLECTIONS};
use std::collections::BTreeMap;
use std::fmt;
use tdh_core::arith;
use tdh_core::bignum::U256;
use tdh_core::eligibility::{self, Eligibility, MintInfo};
use tdh_core::holdings::TokenValues;
use tdh_core::registry::Registry;
use tdh_core::scores;
use tdh_core::types::{token_label, Collection, TokenKey};

/// P26 §8.7's limit on `base * beta`.
const RANGE_LIMIT: u128 = 1 << 53;

/// An independently written implementation of P26 §8.2 `BASE` and §8.4
/// `FINAL`, in hundredths, used to attribute an arithmetic mismatch.
pub trait ReferenceArithmetic {
    fn base(&self, rate_hundredths: u64, raw: u64) -> u64;
    fn final_tdh(&self, base: u64, beta_hundredths: u64) -> u64;
}

/// One finding of L1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum L1Problem {
    RateNotHundredths {
        token: TokenKey,
    },
    BoostNotHundredths,
    ZeroBalance {
        token: TokenKey,
    },
    ZeroDayEntry {
        token: TokenKey,
    },
    DaysCount {
        token: TokenKey,
        days: u64,
        balance: u64,
    },
    DaysSum {
        token: TokenKey,
        sum: u64,
        raw: u64,
    },
    Range {
        token: TokenKey,
    },
    /// A record column that is not the sum of the record's own values.
    Sum {
        column: &'static str,
        sum: u64,
        live: u64,
    },
    /// An identity token value that is not the sum over its wallets.
    Merge {
        token: TokenKey,
        what: &'static str,
        wallets: u64,
        live: u64,
    },
    /// A wallet token whose `tdh` is not our `BASE(rate, raw)`.
    Base {
        token: TokenKey,
        expected: u64,
        live: u64,
    },
    /// A collection whose final is not the sum of our `FINAL(tdh, boost)`.
    Final {
        collection: Collection,
        expected: u64,
        live: u64,
    },
    /// The reference implementation reproduces the live arithmetic that
    /// ours does not.
    ReferenceReproduces,
    /// The boost is not beta of the record's own balances.
    BoostFromBalances {
        expected_hundredths: u64,
        live_hundredths: u64,
    },
}

/// What a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Structural,
    Arithmetic,
    Reproduced,
    Input,
}

impl L1Problem {
    pub fn category(&self) -> Category {
        match self {
            L1Problem::Base { .. } | L1Problem::Final { .. } => Category::Arithmetic,
            L1Problem::ReferenceReproduces => Category::Reproduced,
            L1Problem::BoostFromBalances { .. } => Category::Input,
            _ => Category::Structural,
        }
    }
}

/// What L1 concludes about a live record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum L1Verdict {
    /// The record follows P26 §8 on its own inputs.
    Consistent,
    /// An input differs from ours (diagnostic only).
    Input,
    /// Our arithmetic is at fault: class C.
    OurArithmetic,
    /// The record follows no P26 rule: class D.
    OutsideRule,
}

impl fmt::Display for L1Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            L1Problem::RateNotHundredths { token } => {
                write!(f, "{}: hodl_rate has more than two decimals", token_label(token))
            }
            L1Problem::BoostNotHundredths => write!(f, "boost has more than two decimals"),
            L1Problem::ZeroBalance { token } => write!(f, "{}: balance 0", token_label(token)),
            L1Problem::ZeroDayEntry { token } => write!(f, "{}: a zero in days_held_per_edition", token_label(token)),
            L1Problem::DaysCount { token, days, balance } => {
                write!(f, "{}: {} day entries for balance {}", token_label(token), days, balance)
            }
            L1Problem::DaysSum { token, sum, raw } => {
                write!(f, "{}: days sum to {}, tdh__raw is {}", token_label(token), sum, raw)
            }
            L1Problem::Range { token } => {
                write!(
                    f,
                    "{}: base * beta is outside the range the TDH v1.4 specification allows (section 8.7)",
                    token_label(token)
                )
            }
            L1Problem::Sum { column, sum, live } => {
                write!(f, "{}: the values sum to {}, the row says {}", column, sum, live)
            }
            L1Problem::Merge { token, what, wallets, live } => {
                write!(f, "{} {}: wallets sum to {}, the identity says {}", token_label(token), what, wallets, live)
            }
            L1Problem::Base { token, expected, live } => {
                write!(f, "{}: BASE(rate, raw) is {}, tdh is {}", token_label(token), expected, live)
            }
            L1Problem::Final { collection, expected, live } => {
                write!(f, "{}: sum of FINAL is {}, boosted is {}", collection.name(), expected, live)
            }
            L1Problem::ReferenceReproduces => write!(f, "the reference implementation reproduces the live values"),
            L1Problem::BoostFromBalances { expected_hundredths, live_hundredths } => write!(
                f,
                "boost {} is not beta {} of the record's own balances",
                crate::number::Decimal::from_hundredths(*live_hundredths),
                crate::number::Decimal::from_hundredths(*expected_hundredths)
            ),
        }
    }
}

/// The verdict of a list of findings.
pub fn verdict(problems: &[L1Problem]) -> L1Verdict {
    let has = |c: Category| problems.iter().any(|p| p.category() == c);
    if has(Category::Structural) {
        L1Verdict::OutsideRule
    } else if has(Category::Arithmetic) {
        if has(Category::Reproduced) {
            L1Verdict::OurArithmetic
        } else {
            L1Verdict::OutsideRule
        }
    } else if has(Category::Input) {
        L1Verdict::Input
    } else {
        L1Verdict::Consistent
    }
}

/// `BASE` and `FINAL` checks of one row with the given arithmetic.
fn arithmetic(
    row: &UploadRow,
    level: Level,
    beta: u64,
    base: &dyn Fn(u64, u64) -> u64,
    fin: &dyn Fn(u64, u64) -> u64,
) -> Vec<L1Problem> {
    let mut p = Vec::new();
    for (i, list) in row.tokens.iter().enumerate() {
        let c = COLLECTIONS[i];
        let mut final_sum = 0u64;
        let mut computable = true;
        for t in list {
            let key = (c, t.id);
            if level == Level::Wallet {
                if let Some(rate) = t.hodl_rate.hundredths() {
                    let expected = base(rate, t.tdh_raw);
                    if expected != t.tdh {
                        p.push(L1Problem::Base { token: key, expected, live: t.tdh });
                    }
                }
            }
            if (t.tdh as u128) * (beta as u128) >= RANGE_LIMIT {
                computable = false;
            } else {
                final_sum += fin(t.tdh, beta);
            }
        }
        if computable && final_sum != row.sums[i].boosted {
            p.push(L1Problem::Final { collection: c, expected: final_sum, live: row.sums[i].boosted });
        }
    }
    p
}

/// Run L1 on one live row. `wallet_rows` (the wallet upload by address)
/// enables the identity merge check; `elig` (our eligibility) the boost
/// check; `reference` the attribution of arithmetic mismatches.
pub fn check_row(
    row: &UploadRow,
    level: Level,
    wallet_rows: Option<&BTreeMap<String, &UploadRow>>,
    elig: Option<&Eligibility>,
    reg: &Registry,
    reference: Option<&dyn ReferenceArithmetic>,
) -> Vec<L1Problem> {
    let mut p = Vec::new();
    let beta = row.boost.hundredths();
    if beta.is_none() {
        p.push(L1Problem::BoostNotHundredths);
    }
    // Sums of the member wallets' tokens, for the identity merge check.
    let merged: Option<BTreeMap<TokenKey, (u64, u64, u64)>> = match (&row.key, wallet_rows) {
        (crate::upload::RowKey::Identity { wallets, .. }, Some(rows)) => {
            let mut m: BTreeMap<TokenKey, (u64, u64, u64)> = BTreeMap::new();
            for w in wallets {
                if let Some(wr) = rows.get(&w.to_string()) {
                    for (k, t) in wr.token_map() {
                        let e = m.entry(k).or_default();
                        e.0 += t.tdh;
                        e.1 += t.balance;
                        e.2 += t.tdh_raw;
                    }
                }
            }
            Some(m)
        }
        _ => None,
    };
    let names =
        [("memes_tdh", "memes_tdh__raw"), ("gradients_tdh", "gradients_tdh__raw"), ("nextgen_tdh", "nextgen_tdh__raw")];
    let (mut tdh_total, mut raw_total, mut boosted_total) = (0u64, 0u64, 0u64);
    for (i, list) in row.tokens.iter().enumerate() {
        let c = COLLECTIONS[i];
        let (mut tdh_sum, mut raw_sum) = (0u64, 0u64);
        for t in list {
            let key = (c, t.id);
            if t.balance == 0 {
                p.push(L1Problem::ZeroBalance { token: key });
            }
            if t.days_held_per_edition.contains(&0) {
                p.push(L1Problem::ZeroDayEntry { token: key });
            }
            let days = t.days_held_per_edition.len() as u64;
            if days > t.balance {
                p.push(L1Problem::DaysCount { token: key, days, balance: t.balance });
            }
            let sum: u64 = t.days_held_per_edition.iter().sum();
            if sum != t.tdh_raw {
                p.push(L1Problem::DaysSum { token: key, sum, raw: t.tdh_raw });
            }
            if t.hodl_rate.hundredths().is_none() {
                p.push(L1Problem::RateNotHundredths { token: key });
            }
            if let Some(m) = &merged {
                let (w_tdh, w_bal, w_raw) = m.get(&key).copied().unwrap_or_default();
                for (what, wallets, live) in
                    [("tdh", w_tdh, t.tdh), ("balance", w_bal, t.balance), ("tdh__raw", w_raw, t.tdh_raw)]
                {
                    if wallets != live {
                        p.push(L1Problem::Merge { token: key, what, wallets, live });
                    }
                }
            }
            if let Some(b) = beta {
                if (t.tdh as u128) * (b as u128) >= RANGE_LIMIT {
                    p.push(L1Problem::Range { token: key });
                }
            }
            tdh_sum += t.tdh;
            raw_sum += t.tdh_raw;
        }
        let s = row.sums[i];
        if tdh_sum != s.tdh {
            p.push(L1Problem::Sum { column: names[i].0, sum: tdh_sum, live: s.tdh });
        }
        if raw_sum != s.raw {
            p.push(L1Problem::Sum { column: names[i].1, sum: raw_sum, live: s.raw });
        }
        tdh_total += tdh_sum;
        raw_total += raw_sum;
        boosted_total += s.boosted;
    }
    if tdh_total != row.tdh {
        p.push(L1Problem::Sum { column: "tdh", sum: tdh_total, live: row.tdh });
    }
    if raw_total != row.tdh_raw {
        p.push(L1Problem::Sum { column: "tdh__raw", sum: raw_total, live: row.tdh_raw });
    }
    if boosted_total != row.boosted_tdh {
        p.push(L1Problem::Sum { column: "boosted_tdh", sum: boosted_total, live: row.boosted_tdh });
    }
    if let Some(b) = beta {
        let ours = arithmetic(row, level, b, &|r, raw| arith::base(r as u128, raw as u128) as u64, &|base, beta| {
            arith::final_tdh(base, beta) as u64
        });
        if !ours.is_empty() {
            if let Some(reference) = reference {
                let theirs = arithmetic(row, level, b, &|r, raw| reference.base(r, raw), &|base, beta| {
                    reference.final_tdh(base, beta)
                });
                if theirs.is_empty() {
                    p.push(L1Problem::ReferenceReproduces);
                }
            }
        }
        p.extend(ours);
        if let Some(e) = elig {
            let mut tokens: BTreeMap<TokenKey, TokenValues> = BTreeMap::new();
            for (k, t) in row.token_map() {
                tokens.insert(k, TokenValues { balance: t.balance as u128, ..Default::default() });
            }
            let expected = scores::boost(&tokens, e, reg) as u64;
            if expected != b {
                p.push(L1Problem::BoostFromBalances { expected_hundredths: expected, live_hundredths: b });
            }
        }
    }
    p
}

/// L1 over every row of an upload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct L1Summary {
    pub rows: u64,
    pub tokens: u64,
    pub consistent: u64,
    pub input_only: u64,
    pub our_arithmetic: u64,
    pub outside_rule: u64,
    /// Up to 20 examples: key and finding.
    pub examples: Vec<(String, String)>,
}

/// Run L1 on every row.
pub fn check_upload(
    rows: &[UploadRow],
    level: Level,
    wallet_rows: Option<&BTreeMap<String, &UploadRow>>,
    elig: Option<&Eligibility>,
    reg: &Registry,
    reference: Option<&dyn ReferenceArithmetic>,
) -> L1Summary {
    let mut s = L1Summary::default();
    for row in rows {
        s.rows += 1;
        s.tokens += row.tokens.iter().map(|l| l.len() as u64).sum::<u64>();
        let p = check_row(row, level, wallet_rows, elig, reg, reference);
        match verdict(&p) {
            L1Verdict::Consistent => s.consistent += 1,
            L1Verdict::Input => s.input_only += 1,
            L1Verdict::OurArithmetic => s.our_arithmetic += 1,
            L1Verdict::OutsideRule => s.outside_rule += 1,
        }
        for x in p {
            if s.examples.len() < 20 {
                s.examples.push((row.key.text(), x.to_string()));
            }
        }
    }
    s
}

/// The eligibility of a cycle in which Memes `1..=n_memes` are eligible:
/// enough for the boost check when only the eligible Meme count is known
/// (for example from `/api/tdh/rules`, or the fixture README). Seasons and
/// boostable seasons come from `tdh_core::eligibility::evaluate`.
pub fn eligibility_for_meme_count(n_memes: u64, reg: &Registry) -> Eligibility {
    let mut mints = BTreeMap::new();
    for id in 1..=n_memes {
        mints.insert((Collection::Memes, U256::from_u128(id as u128)), MintInfo { first_mint: 0, minted: 1 });
    }
    eligibility::evaluate(&mints, &BTreeMap::new(), reg, reg.eligibility_min_age_s.into())
        .expect("a synthetic eligibility within range")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::number::Decimal;
    use crate::upload::{CollectionSums, RowKey, UploadToken};
    use tdh_core::types::Address;

    fn token(id: u128, balance: u64, rate_h: u64, days: Vec<u64>) -> UploadToken {
        let raw: u64 = days.iter().sum();
        UploadToken {
            id: U256::from_u128(id),
            balance,
            hodl_rate: Decimal::from_hundredths(rate_h),
            tdh: arith::base(rate_h as u128, raw as u128) as u64,
            tdh_raw: raw,
            days_held_per_edition: days,
            rank: 1,
        }
    }

    /// A self-consistent wallet row holding the given Memes at boost `b`.
    fn row(tokens: Vec<UploadToken>, b: u64) -> UploadRow {
        let tdh: u64 = tokens.iter().map(|t| t.tdh).sum();
        let raw: u64 = tokens.iter().map(|t| t.tdh_raw).sum();
        let fin: u64 = tokens.iter().map(|t| arith::final_tdh(t.tdh, b) as u64).sum();
        UploadRow {
            line: 2,
            key: RowKey::Wallet(Address([9; 20])),
            boosted_tdh: fin,
            tdh,
            tdh_raw: raw,
            boost: Decimal::from_hundredths(b),
            sums: [CollectionSums { boosted: fin, tdh, raw }, Default::default(), Default::default()],
            tokens: [tokens, vec![], vec![]],
            ranks: Default::default(),
            owner_balances: Default::default(),
        }
    }

    fn check(r: &UploadRow, reference: Option<&dyn ReferenceArithmetic>) -> Vec<L1Problem> {
        check_row(r, Level::Wallet, None, None, &Registry::v1_0(), reference)
    }

    /// A reference whose BASE rounds half down: it reproduces live data
    /// written with that rule.
    struct HalfDown;

    impl ReferenceArithmetic for HalfDown {
        fn base(&self, r: u64, raw: u64) -> u64 {
            (r * raw + 49) / 100
        }

        fn final_tdh(&self, base: u64, beta: u64) -> u64 {
            arith::final_tdh(base, beta) as u64
        }
    }

    #[test]
    fn a_consistent_row() {
        let reg = Registry::v1_0();
        let r = row(vec![token(1, 2, 394, vec![60, 50]), token(5, 1, 1271, vec![])], 100);
        assert!(check(&r, None).is_empty());
        // With a 560-Meme eligibility, holding two Memes gives no boost.
        let e = eligibility_for_meme_count(560, &reg);
        assert!(check_row(&r, Level::Wallet, None, Some(&e), &reg, None).is_empty());
    }

    #[test]
    fn arithmetic_is_ours_only_if_a_reference_reproduces_it() {
        // 394 * 50 = 19700: BASE is 197 either way. 395 * 50 = 19750: a
        // half, 198 half up, 197 half down.
        let mut r = row(vec![token(1, 1, 395, vec![50])], 100);
        r.tokens[0][0].tdh = 197;
        r.tdh = 197;
        r.sums[0].tdh = 197;
        r.sums[0].boosted = 197;
        r.boosted_tdh = 197;
        let p = check(&r, None);
        assert_eq!(
            p,
            vec![L1Problem::Base { token: (Collection::Memes, U256::from_u128(1)), expected: 198, live: 197 }]
        );
        // No implementation reproduces it: a rule outside P26 §8.
        assert_eq!(verdict(&p), L1Verdict::OutsideRule);
        // The reference reproduces it: our defect.
        let p = check(&r, Some(&HalfDown));
        assert!(p.contains(&L1Problem::ReferenceReproduces));
        assert_eq!(verdict(&p), L1Verdict::OurArithmetic);
    }

    #[test]
    fn structural_findings() {
        let reg = Registry::v1_0();
        let mut r = row(vec![token(1, 2, 394, vec![60, 50])], 100);
        r.tokens[0][0].days_held_per_edition = vec![60, 49];
        assert_eq!(verdict(&check(&r, None)), L1Verdict::OutsideRule);
        let mut r = row(vec![token(1, 2, 394, vec![60, 50])], 100);
        r.tokens[0][0].hodl_rate = Decimal { units: 3945, scale: 3 };
        assert_eq!(verdict(&check(&r, None)), L1Verdict::OutsideRule);
        let mut r = row(vec![token(1, 2, 394, vec![60, 50])], 100);
        r.boosted_tdh += 1;
        assert!(check(&r, None).iter().any(|x| matches!(x, L1Problem::Sum { column: "boosted_tdh", .. })));
        let mut r = row(vec![token(1, 1, 394, vec![60, 50])], 100);
        r.tokens[0][0].balance = 1;
        assert!(check(&r, None).iter().any(|x| matches!(x, L1Problem::DaysCount { .. })));
        // A boost the balances do not give: an input, not arithmetic.
        let r = row(vec![token(1, 2, 394, vec![60, 50])], 105);
        let e = eligibility_for_meme_count(560, &reg);
        let p = check_row(&r, Level::Wallet, None, Some(&e), &reg, None);
        assert_eq!(p, vec![L1Problem::BoostFromBalances { expected_hundredths: 100, live_hundredths: 105 }]);
        assert_eq!(verdict(&p), L1Verdict::Input);
    }

    #[test]
    fn identity_merge() {
        let reg = Registry::v1_0();
        let w1 = row(vec![token(1, 1, 394, vec![60])], 100);
        let mut w2 = row(vec![token(1, 1, 394, vec![50])], 100);
        w2.key = RowKey::Wallet(Address([8; 20]));
        let mut id = row(vec![], 100);
        let t = UploadToken {
            id: U256::from_u128(1),
            balance: 2,
            hodl_rate: Decimal::from_hundredths(394),
            tdh: w1.tdh + w2.tdh,
            tdh_raw: 110,
            days_held_per_edition: vec![60, 50],
            rank: 1,
        };
        id.tdh = t.tdh;
        id.tdh_raw = 110;
        id.sums[0] = CollectionSums { boosted: arith::final_tdh(t.tdh, 100) as u64, tdh: t.tdh, raw: 110 };
        id.boosted_tdh = id.sums[0].boosted;
        id.tokens[0] = vec![t];
        id.key = RowKey::Identity { key: "k".into(), wallets: vec![Address([8; 20]), Address([9; 20])] };
        let mut rows = BTreeMap::new();
        rows.insert(Address([9; 20]).to_string(), &w1);
        rows.insert(Address([8; 20]).to_string(), &w2);
        assert!(check_row(&id, Level::Identity, Some(&rows), None, &reg, None).is_empty());
        rows.remove(&Address([8; 20]).to_string());
        let p = check_row(&id, Level::Identity, Some(&rows), None, &reg, None);
        assert_eq!(p.len(), 3);
        assert_eq!(verdict(&p), L1Verdict::OutsideRule);
    }
}
