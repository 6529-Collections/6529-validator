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
    let held = |id: U256| -> u128 { tokens.get(&(Collection::Memes, id)).map(|v| v.balance).unwrap_or(0) };
    let meme_balance = |id: &U256| tokens.get(&(Collection::Memes, *id)).map(|v| v.balance).unwrap_or(0);

    // sets: min balance over eligible Memes if every one is held, else 0;
    // sets = 0 when no Meme is eligible (P26 §8.3).
    let all_held = !elig.eligible_memes.is_empty() && elig.eligible_memes.iter().all(|i| meme_balance(i) > 0);
    let sets = if all_held { elig.eligible_memes.iter().map(meme_balance).min().unwrap_or(0) } else { 0 };

    let meme_u = if sets >= 1 {
        u128::from(reg.season_bonus_u) * elig.boostable.len() as u128
            + arith::additional_sets_with(sets, reg.additional_set_first_u.into(), reg.additional_set_ratio_e4.into())
    } else {
        let mut u = 0u128;
        for s in &elig.boostable {
            let end = s.end.expect("a boostable season is never the open-ended current season");
            let complete = (s.start..=end).all(|id| held(U256::from_u128(id)) > 0);
            if s.id == 1 && !complete {
                if reg.genesis_ids.iter().all(|&id| held(id) > 0) {
                    u += u128::from(reg.genesis_bonus_u);
                }
                if reg.nakamoto_ids.iter().all(|&id| held(id) > 0) {
                    u += u128::from(reg.nakamoto_bonus_u);
                }
            } else if complete {
                u += u128::from(reg.season_bonus_u);
            }
        }
        u
    };
    let g = tokens.iter().filter(|(k, v)| k.0 == Collection::Gradients && v.balance > 0).count() as u128;
    let grad_u = u128::from(reg.gradient_bonus_u) * g.min(u128::from(reg.gradient_max_count));
    arith::beta_cents(meme_u, grad_u)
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
