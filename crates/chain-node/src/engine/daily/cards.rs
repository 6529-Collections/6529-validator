//! Per-card explanations of a profile's daily TDH. These are read-only
//! figures. Decision credit and voting use their own execution rules.

use super::details::{Details, Figures};
use chain_exec::ratings::cap::{cap_wallets_with_parts, CapPart};
use chain_exec::tdh::{DayLists, TdhInputs};
use chain_tx::hash::B32;
use std::collections::BTreeMap;

/// Limit work per profile read, counting input token rows before aggregation.
pub const MAX_TOKEN_ROWS: usize = 16_384;

#[derive(Debug, PartialEq, Eq)]
pub struct Card {
    pub contract: [u8; 20],
    /// Full uint256 in big-endian order.
    pub token_id: B32,
    pub credited_tdh: u128,
    pub rate_e4: u128,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Allocation {
    pub tdh: u128,
    pub rate_e4: u128,
    /// One row per contract and token ID, in that order.
    pub rows: Vec<Card>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// Execution credits a split group once, without assigning cards or a rate.
    Split,
    /// The node lacks matching local records for the applied calculation.
    Details,
    TooLarge,
}

/// Match both the membership and final amount. The figures for a split
/// describe the original group, including wallets outside the profile.
pub fn part_figures<'a>(part: &CapPart<'_>, details: Option<&'a Details>) -> Option<&'a Figures> {
    let details = details?;
    match part {
        CapPart::Missing(_) => None,
        CapPart::Wallet(leaf) => details.wallet(&leaf.wallet).filter(|f| {
            f.final_tdh == u128::from(leaf.wallet_tdh) && f.wallets.len() == 1 && f.wallets[0].0 == leaf.wallet
        }),
        CapPart::Whole(leaf, members) | CapPart::Split { leaf, cluster: members, .. } => {
            details.cluster(&leaf.cid).filter(|f| {
                f.final_tdh == u128::from(leaf.identity_tdh)
                    && f.wallets.iter().map(|w| w.0).eq(members.iter().map(|m| m.wallet))
            })
        }
    }
}

/// Use the bound wallets at the read height and the local details selected
/// by the applied day and both roots. Missing leaves contribute nothing.
/// A split, even alongside whole groups, cannot give a complete allocation.
pub fn allocate(
    lists: &dyn TdhInputs,
    day: &DayLists,
    mine: &[[u8; 20]],
    details: Option<&Details>,
) -> Result<Allocation, Unavailable> {
    if mine.len() > chain_tx::work::MAX_WALLETS_CEILING as usize {
        return Err(Unavailable::TooLarge);
    }
    let mut selected = Vec::with_capacity(mine.len());
    let mut split = false;
    let tdh = cap_wallets_with_parts(lists, day, mine, |part, credited| match part {
        CapPart::Missing(_) => {}
        CapPart::Split { .. } => split = true,
        CapPart::Wallet(_) | CapPart::Whole(..) => {
            selected.push(part_figures(&part, details).filter(|f| f.final_tdh == credited));
        }
    })
    .map_err(|_| Unavailable::Details)?;
    if split {
        return Err(Unavailable::Split);
    }

    let mut remaining = MAX_TOKEN_ROWS;
    let mut cards = BTreeMap::new();
    let mut rate_e4 = 0u128;
    for record in selected {
        let f = record.ok_or(Unavailable::Details)?;
        remaining = remaining.checked_sub(f.tokens.len()).ok_or(Unavailable::TooLarge)?;
        let mut amount = 0u128;
        let mut rate = 0u128;
        for t in &f.tokens {
            // The record has already rounded FINAL once per token. Repricing
            // the combined holdings would also change the record's boost.
            let earned = u128::from(t.final_tdh);
            let daily = t
                .rate_cents
                .checked_mul(u128::from(t.positive_copies))
                .and_then(|v| v.checked_mul(f.beta))
                .ok_or(Unavailable::Details)?;
            amount += earned;
            rate = rate.checked_add(daily).ok_or(Unavailable::Details)?;
            let row = cards.entry((t.contract.0, t.id.0)).or_insert(Card {
                contract: t.contract.0,
                token_id: t.id.0,
                credited_tdh: 0,
                rate_e4: 0,
            });
            row.credited_tdh += earned;
            row.rate_e4 = row.rate_e4.checked_add(daily).ok_or(Unavailable::Details)?;
        }
        if (amount, rate) != (f.final_tdh, f.rate_e4) {
            return Err(Unavailable::Details);
        }
        rate_e4 = rate_e4.checked_add(rate).ok_or(Unavailable::Details)?;
    }
    Ok(Allocation { tdh, rate_e4, rows: cards.into_values().collect() })
}

#[cfg(test)]
mod tests;
