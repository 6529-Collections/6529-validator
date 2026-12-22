//! Eligibility, edition sizes, rates and seasons (P26 §5).

use crate::arith::rate_cents_min;
use crate::bignum::{BigUint, U256};
use crate::registry::Registry;
use crate::types::{Collection, TokenKey, Transfer, ZERO};
use std::collections::{BTreeMap, BTreeSet};

/// Per-token mint facts from transfers in blocks `<= B` (§3.4, §5.1, §5.2).
#[derive(Clone, Debug)]
pub struct MintInfo {
    /// Timestamp of the first mint in canonical order, of any amount.
    pub first_mint: u64,
    /// Sum of mint amounts (`minted[i]` of §5.2).
    pub minted: u128,
}

/// Collect mint facts. A mint is a transfer from `ZERO` to another address
/// (§3.4), of any amount, including the zero-amount creation mint; a
/// transfer from `ZERO` to `ZERO` is not a mint.
pub fn mint_info(canonical: &[&Transfer]) -> Result<BTreeMap<TokenKey, MintInfo>, String> {
    let mut out: BTreeMap<TokenKey, MintInfo> = BTreeMap::new();
    for t in canonical {
        if t.from != ZERO || t.to == ZERO {
            continue;
        }
        let e = out.entry(t.token_key()).or_insert(MintInfo { first_mint: t.timestamp, minted: 0 });
        e.minted = e.minted.checked_add(t.amount).ok_or("minted sum overflows u128")?;
    }
    Ok(out)
}

/// A season of the cycle's season list (§5.4). `id` is the 1-based
/// position in `season_starts`; `end` is inclusive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Season {
    pub id: usize,
    pub start: u128,
    pub end: Option<u128>,
}

#[derive(Clone, Debug)]
pub struct Eligibility {
    pub eligible: BTreeSet<TokenKey>,
    /// Eligible Meme ids, ascending.
    pub eligible_memes: Vec<U256>,
    /// `E[i]` for eligible Memes (§5.2).
    pub editions: BTreeMap<U256, u128>,
    /// `H` (§5.2). Zero when no Meme is eligible (P26 §5.2).
    pub h: u128,
    /// `G` (§5.3).
    pub gradient_count: u128,
    /// `Nc` per NextGen collection `c` (§5.3).
    pub nextgen_counts: BTreeMap<U256, u128>,
    /// Rate in cents of every eligible token (§5.3), except a Meme whose
    /// effective edition is 0, which has none (P26 §5.2).
    pub rates: BTreeMap<TokenKey, u128>,
    /// The cycle's season list (§5.4).
    pub seasons: Vec<Season>,
    /// Boostable seasons, ascending id (§5.4).
    pub boostable: Vec<Season>,
}

/// P26 §8.7: every `RATE` input is below `2^53`; a cycle with a larger one
/// is outside `tdh-v1.4` and has no result.
const RANGE_LIMIT: u128 = 1 << 53;

fn rate_input(v: u128, what: &str) -> Result<u64, String> {
    if v >= RANGE_LIMIT {
        return Err(format!("{} = {} is outside the tdh-v1.4 range (P26 §8.7)", what, v));
    }
    Ok(v as u64)
}

/// NextGen collection index `c = t div nextgen_collection_divisor` (§5.3).
pub fn nextgen_collection(t: &U256, reg: &Registry) -> U256 {
    let (q, _) = t.to_big().divmod(&BigUint::from_u128(reg.nextgen_collection_divisor.into()));
    U256::from_big(&q).expect("quotient fits in 256 bits")
}

/// Evaluate §5.1-§5.4 for a cycle with cutoff timestamp `t`.
/// `claim_total_max` maps a Meme id to `totalMax` of its Manifold lazy claim
/// at `B`; an absent id has no claim.
pub fn evaluate(
    mints: &BTreeMap<TokenKey, MintInfo>,
    claim_total_max: &BTreeMap<U256, u128>,
    reg: &Registry,
    t: u64,
) -> Result<Eligibility, String> {
    // §5.1: Memes and Gradients need firstMint <= T - 86400; NextGen tokens
    // need only a mint at or before B.
    let threshold = i128::from(t) - i128::from(reg.eligibility_min_age_s);
    let mut eligible = BTreeSet::new();
    for (key, info) in mints {
        let ok = match key.0 {
            Collection::Memes | Collection::Gradients => (info.first_mint as i128) <= threshold,
            Collection::NextGen => true,
        };
        if ok {
            eligible.insert(*key);
        }
    }
    let eligible_memes: Vec<U256> =
        eligible.iter().filter(|k| k.0 == Collection::Memes).map(|k| k.1).collect();

    // §5.2: effective editions and H.
    let mut editions = BTreeMap::new();
    for id in &eligible_memes {
        let minted = mints[&(Collection::Memes, *id)].minted as i128;
        let adj = if *id == reg.firstgm_id { i128::from(reg.firstgm_edition_adjustment) } else { 0 };
        let m = minted + adj;
        // A floor applies only below the threshold: from 300 copies on no
        // top-up is made and the minted count is the edition.
        let floor = match claim_total_max.get(id) {
            Some(&tm) if tm > 0 && m < i128::from(reg.edition_floor_threshold) => tm.min(u128::from(reg.edition_floor_cap)),
            _ => 0,
        };
        // E[i] >= 0 because the floor is. A Meme with E[i] = 0 stays
        // eligible but has no rate (P26 §5.2).
        let e = m.max(floor as i128);
        editions.insert(*id, e as u128);
    }
    let h = editions.values().copied().max().unwrap_or(0);

    // §5.3: G and Nc count token ids minted at or before B, eligible or not.
    let gradient_count = mints.keys().filter(|k| k.0 == Collection::Gradients).count() as u128;
    let mut nextgen_counts: BTreeMap<U256, u128> = BTreeMap::new();
    for k in mints.keys().filter(|k| k.0 == Collection::NextGen) {
        *nextgen_counts.entry(nextgen_collection(&k.1, reg)).or_insert(0) += 1;
    }

    // §8.7: H, G and every Nc are below 2^53 (E[i] <= H).
    let h64 = rate_input(h, "H")?;
    let g64 = rate_input(gradient_count, "G")?;
    for nc in nextgen_counts.values() {
        rate_input(*nc, "Nc")?;
    }
    let mut rates = BTreeMap::new();
    for key in &eligible {
        let r = match key.0 {
            Collection::Memes => {
                let e = editions[&key.1];
                if e == 0 {
                    continue;
                }
                rate_cents_min(h64, e as u64, None)
            }
            Collection::Gradients => {
                rate_cents_min(h64, g64, Some(u64::from(reg.gradient_rate_minimum_c)))
            }
            Collection::NextGen => {
                let nc = nextgen_counts[&nextgen_collection(&key.1, reg)];
                rate_cents_min(h64, nc as u64, None)
            }
        };
        rates.insert(*key, r);
    }

    // §5.4: seasons with start_k <= n_memes, the number of eligible Memes
    // (P26 §5.1). The registry was validated (§10): it starts at 1 and
    // strictly increases. A season ends before the next listed start; the
    // cycle's current season is never boostable, so its end is never used.
    // Starts are uint256 (§10); a listed one is at most n_memes, so it fits
    // in u128.
    let n_eligible = eligible_memes.len() as u128;
    let listed: Vec<u128> = reg
        .season_starts
        .iter()
        .filter_map(|s| s.to_u128())
        .filter(|&s| s <= n_eligible)
        .collect();
    let seasons: Vec<Season> = listed
        .iter()
        .enumerate()
        .map(|(i, &start)| Season { id: i + 1, start, end: listed.get(i + 1).map(|next| next - 1) })
        .collect();
    let current = seasons.last().map(|s| s.id);
    let boostable = seasons
        .iter()
        .filter(|s| Some(s.id) != current && s.id as u64 <= u64::from(reg.last_boosted_season) && reg.season_bonus_u > 0)
        .cloned()
        .collect();

    Ok(Eligibility {
        eligible,
        eligible_memes,
        editions,
        h,
        gradient_count,
        nextgen_counts,
        rates,
        seasons,
        boostable,
    })
}
