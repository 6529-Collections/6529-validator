//! Records, boost, final and daily rate (P26 §7.3, §8.3, §8.4, §8.6).

use crate::arith;
use crate::bignum::U256;
use crate::eligibility::Eligibility;
use crate::holdings::TokenValues;
use crate::registry::Registry;
use crate::types::{Address, Collection, TokenKey};
use std::collections::BTreeMap;

/// A wallet or identity record (§7.3).
#[derive(Clone, Debug)]
pub struct Record {
    pub key: String,
    pub wallets: Vec<Address>,
    /// Per eligible token with a positive balance.
    pub tokens: BTreeMap<TokenKey, TokenValues>,
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    /// `beta`, the boost in cents (§8.3).
    pub beta: u128,
    /// `final` (§8.4).
    pub final_tdh: u128,
    /// Per-token `FINAL(base, beta)` of this record (P26 §9).
    pub token_finals: BTreeMap<TokenKey, u128>,
    /// Daily rate in `10^-4` TDH per day of this record (P26 §8.6).
    pub rate_e4: u128,
}

/// §8.3: the boost of a record in cents, from its per-token balances.
/// "Held" means a positive balance of an eligible token, zero-day copies
/// included (P26 §8.3).
pub fn boost(tokens: &BTreeMap<TokenKey, TokenValues>, elig: &Eligibility, reg: &Registry) -> u128 {
    boost_parts(tokens, elig, reg, |_| {}).beta()
}

/// P26 section 8.3 before rounding. Suffix _u means millionths of the multiplier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoostParts {
    pub sets: u128,
    pub complete_seasons: u128,
    pub seasons_u: u128,
    pub additional_sets_u: u128,
    pub genesis_u: u128,
    pub nakamoto_u: u128,
    pub gradients: u128,
    pub counted_gradients: u128,
    pub gradients_u: u128,
}

impl BoostParts {
    /// One rounding after adding all applicable components.
    pub fn beta(&self) -> u128 {
        let meme_u = self.seasons_u + self.additional_sets_u + self.genesis_u + self.nakamoto_u;
        arith::beta_cents(meme_u, self.gradients_u)
    }
}

/// The same calculation for a wallet and a cutoff consolidation.
pub fn boost_parts(
    tokens: &BTreeMap<TokenKey, TokenValues>,
    elig: &Eligibility,
    reg: &Registry,
    mut record_season: impl FnMut(usize),
) -> BoostParts {
    let held = |id: U256| -> u128 { tokens.get(&(Collection::Memes, id)).map(|v| v.balance).unwrap_or(0) };
    let meme_balance = |id: &U256| tokens.get(&(Collection::Memes, *id)).map(|v| v.balance).unwrap_or(0);

    // sets: min balance over eligible Memes if every one is held, else 0;
    // sets = 0 when no Meme is eligible (P26 §8.3).
    let all_held = !elig.eligible_memes.is_empty() && elig.eligible_memes.iter().all(|i| meme_balance(i) > 0);
    let sets = if all_held { elig.eligible_memes.iter().map(meme_balance).min().unwrap_or(0) } else { 0 };

    let mut parts = BoostParts { sets, ..BoostParts::default() };
    if sets >= 1 {
        for season in &elig.boostable {
            record_season(season.id);
        }
        parts.complete_seasons = elig.boostable.len() as u128;
        parts.additional_sets_u =
            arith::additional_sets_with(sets, reg.additional_set_first_u.into(), reg.additional_set_ratio_e4.into());
    } else {
        for s in &elig.boostable {
            let end = s.end.expect("a boostable season is never the open-ended current season");
            let complete = (s.start..=end).all(|id| held(U256::from_u128(id)) > 0);
            if s.id == 1 && !complete {
                if reg.genesis_ids.iter().all(|&id| held(id) > 0) {
                    parts.genesis_u += u128::from(reg.genesis_bonus_u);
                }
                if reg.nakamoto_ids.iter().all(|&id| held(id) > 0) {
                    parts.nakamoto_u += u128::from(reg.nakamoto_bonus_u);
                }
            } else if complete {
                record_season(s.id);
                parts.complete_seasons += 1;
            }
        }
    }
    parts.seasons_u = u128::from(reg.season_bonus_u) * parts.complete_seasons;
    parts.gradients = tokens.iter().filter(|(k, v)| k.0 == Collection::Gradients && v.balance > 0).count() as u128;
    parts.counted_gradients = parts.gradients.min(u128::from(reg.gradient_max_count));
    parts.gradients_u = u128::from(reg.gradient_bonus_u) * parts.counted_gradients;
    parts
}

/// P26 §8.7: every `base * beta` is below `2^53`.
const RANGE_LIMIT: u128 = 1 << 53;
/// P26 §8.7: every balance and raw of a record, per token and in total, is
/// below `2^64`.
const COUNT_LIMIT: u128 = 1 << 64;

/// Build a record from its per-token values: totals, boost (§8.3), final
/// (§8.4, one `FINAL` per token on the record's own base) and daily rate
/// (§8.6). A product `base * beta` of `2^53` or more puts the cycle outside
/// `tdh-v1.4` (§8.7).
pub fn make_record(
    key: String,
    wallets: Vec<Address>,
    tokens: BTreeMap<TokenKey, TokenValues>,
    elig: &Eligibility,
    reg: &Registry,
) -> Result<Record, String> {
    let beta = boost(&tokens, elig, reg);
    let mut r = Record {
        key,
        wallets,
        tokens: BTreeMap::new(),
        balance: 0,
        raw: 0,
        base: 0,
        beta,
        final_tdh: 0,
        token_finals: BTreeMap::new(),
        rate_e4: 0,
    };
    let mut rate_sum = 0u128;
    for (k, v) in &tokens {
        let product = v.base.checked_mul(beta).filter(|&p| p < RANGE_LIMIT);
        if product.is_none() {
            return Err(format!("base {} * beta {} is outside the tdh-v1.4 range (P26 §8.7)", v.base, beta));
        }
        let f = arith::final_tdh(v.base as u64, beta as u64);
        r.balance = r.balance.checked_add(v.balance).ok_or("record balance overflows u128")?;
        r.raw = r.raw.checked_add(v.raw).ok_or("record raw overflows u128")?;
        r.base = r.base.checked_add(v.base).ok_or("record base overflows u128")?;
        r.final_tdh = r.final_tdh.checked_add(f).ok_or("record final_tdh overflows u128")?;
        r.token_finals.insert(*k, f);
        rate_sum = elig.rates[k]
            .checked_mul(v.positive_copies)
            .and_then(|x| x.checked_add(rate_sum))
            .ok_or("daily rate overflows u128")?;
    }
    if r.balance >= COUNT_LIMIT
        || r.raw >= COUNT_LIMIT
        || tokens.values().any(|v| v.balance >= COUNT_LIMIT || v.raw >= COUNT_LIMIT)
    {
        return Err(format!(
            "a balance or raw of 2^64 or more in record {} is outside the tdh-v1.4 range (P26 §8.7)",
            r.key
        ));
    }
    r.rate_e4 = beta.checked_mul(rate_sum).ok_or("daily rate overflows u128")?;
    r.tokens = tokens;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eligibility::Season;

    #[test]
    fn bonus_sources_exclude_double_counting_and_include_zero_day_copies() {
        let reg = Registry::v1_0();
        let id = U256::from_u128;
        let first = Season { id: 1, start: 1, end: Some(47) };
        let elig = Eligibility {
            eligible: Default::default(),
            eligible_memes: (1..=48).map(id).collect(),
            editions: Default::default(),
            h: 0,
            gradient_count: 6,
            nextgen_counts: Default::default(),
            rates: Default::default(),
            seasons: vec![first.clone(), Season { id: 2, start: 48, end: None }],
            boostable: vec![first],
        };
        let two = TokenValues { balance: 2, ..Default::default() };
        let mut tokens: BTreeMap<_, _> = (1..=6).map(|i| ((Collection::Gradients, id(i)), two)).collect();
        tokens.extend((1..=4).map(|i| ((Collection::Memes, id(i)), two)));
        let mut seasons = vec![];
        let b = boost_parts(&tokens, &elig, &reg, |i| seasons.push(i));
        assert_eq!((b.genesis_u, b.nakamoto_u, b.seasons_u), (10_000, 10_000, 0));
        assert_eq!((b.gradients, b.counted_gradients, b.gradients_u), (6, 5, 100_000));
        assert!(seasons.is_empty());
        assert_eq!(b.beta(), 112);
        tokens.extend((5..=47).map(|i| ((Collection::Memes, id(i)), two)));
        let b = boost_parts(&tokens, &elig, &reg, |i| seasons.push(i));
        assert_eq!((b.genesis_u, b.nakamoto_u, b.seasons_u), (0, 0, 50_000));
        assert_eq!((b.sets, b.beta()), (0, 115));
        assert_eq!(seasons, [1]);
        tokens.insert((Collection::Memes, id(48)), two);
        let b = boost_parts(&tokens, &elig, &reg, |_| {});
        assert_eq!((b.sets, b.additional_sets_u, b.beta()), (2, 50_000, 120));
    }
}
