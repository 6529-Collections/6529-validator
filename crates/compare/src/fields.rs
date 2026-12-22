//! Which upload fields are compared, which are excluded, and why
//! (P38 §2.4, P53 §12 item 3).
//!
//! Compared fields use exact equality: TDH values are integers and the
//! boost and rate are two-decimal values compared in hundredths, so the
//! tolerance is zero. The BUG-15 fields are listed, never compared (T7).

use std::fmt;

/// A compared field of a record or of one of its tokens (P38 §2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// The record exists on both sides.
    Record,
    /// `boost`: the record's multiplier (P26 §8.3 `beta`).
    Boost,
    /// `boosted_tdh`: the record's final TDH (P26 §8.4).
    BoostedTdh,
    /// `tdh`: the record's base, the sum of its token bases.
    Tdh,
    /// `boosted_memes_tdh`: the sum of FINAL over the record's Memes.
    BoostedMemesTdh,
    BoostedGradientsTdh,
    BoostedNextgenTdh,
    /// `wallets`: the identity's members (identity level only).
    Wallets,
    /// The token `id` is listed on both sides.
    TokenId,
    /// Token `balance`.
    TokenBalance,
    /// Token `tdh__raw`.
    TokenRaw,
    /// Token `tdh`, the token's base.
    TokenTdh,
    /// Token `hodl_rate` (P26 §5.3 rate, in hundredths).
    TokenHodlRate,
}

impl Field {
    /// Every compared field, in report order.
    pub const ALL: [Field; 13] = [
        Field::Record,
        Field::Boost,
        Field::BoostedTdh,
        Field::Tdh,
        Field::BoostedMemesTdh,
        Field::BoostedGradientsTdh,
        Field::BoostedNextgenTdh,
        Field::Wallets,
        Field::TokenId,
        Field::TokenBalance,
        Field::TokenRaw,
        Field::TokenTdh,
        Field::TokenHodlRate,
    ];

    /// The upload's name for the field.
    pub fn upload_name(&self) -> &'static str {
        match self {
            Field::Record => "(record)",
            Field::Boost => "boost",
            Field::BoostedTdh => "boosted_tdh",
            Field::Tdh => "tdh",
            Field::BoostedMemesTdh => "boosted_memes_tdh",
            Field::BoostedGradientsTdh => "boosted_gradients_tdh",
            Field::BoostedNextgenTdh => "boosted_nextgen_tdh",
            Field::Wallets => "wallets",
            Field::TokenId => "token.id",
            Field::TokenBalance => "token.balance",
            Field::TokenRaw => "token.tdh__raw",
            Field::TokenTdh => "token.tdh",
            Field::TokenHodlRate => "token.hodl_rate",
        }
    }

    /// Whether the field belongs to a token.
    pub fn is_token(&self) -> bool {
        matches!(self, Field::TokenId | Field::TokenBalance | Field::TokenRaw | Field::TokenTdh | Field::TokenHodlRate)
    }

    /// A stable code for hashing (ShadowDiff keys).
    pub fn code(&self) -> u8 {
        Field::ALL.iter().position(|f| f == self).expect("listed") as u8 + 1
    }
}

impl fmt::Display for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.upload_name())
    }
}

/// The BUG-15 columns (P26 §12, P38 §2.4 "Excluded", T7): the upload takes
/// them from owner balances at upload time, not from the snapshot
/// (`tdh_upload.ts:110-131`). P38 names `memes_balance`, `unique_memes`,
/// the set counts, Genesis, Nakamoto and the Gradient balance; the same
/// code also replaces `total_balance` and `nextgen_balance`, so they are
/// listed too.
pub const EXCLUDED_BUG15: [&str; 10] = [
    "total_balance",
    "memes_balance",
    "unique_memes",
    "memes_cards_sets",
    "memes_cards_sets_minus1",
    "memes_cards_sets_minus2",
    "genesis",
    "nakamoto",
    "gradients_balance",
    "nextgen_balance",
];

/// Columns neither compared nor excluded, with the reason.
pub const NOT_COMPARED: [(&str, &str); 15] = [
    ("block", "the live cutoff; checked by L0 (T2)"),
    ("date", "names the cycle"),
    ("consolidation_key, wallet", "the alignment keys (the TDH specification's identity key; lowercase address)"),
    ("consolidation_display", "display text; dropped unread"),
    ("tdh__raw", "a sum of token tdh__raw, which is compared; L1 checks the sum"),
    ("memes_tdh", "a sum of token tdh, which is compared; L1 checks the sum"),
    ("memes_tdh__raw", "a sum of token tdh__raw; L1 checks the sum"),
    ("gradients_tdh", "a sum of token tdh; L1 checks the sum"),
    ("gradients_tdh__raw", "a sum of token tdh__raw; L1 checks the sum"),
    ("nextgen_tdh", "a sum of token tdh; L1 checks the sum"),
    ("nextgen_tdh__raw", "a sum of token tdh__raw; L1 checks the sum"),
    (
        "tdh_rank, tdh_rank_memes, tdh_rank_gradients, token rank",
        "ranks are outside what the TDH specification computes",
    ),
    ("token days_held_per_edition", "L1's input: its sum must equal tdh__raw"),
    ("boost_breakdown", "display text"),
    ("ens", "not present in the wallet upload of 2026-10-14"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upload::{COMMON_COLUMNS, CONSOLIDATED_COLUMNS, WALLET_COLUMNS};

    #[test]
    fn every_column_is_accounted_for() {
        let compared = [
            "boost",
            "boosted_tdh",
            "tdh",
            "boosted_memes_tdh",
            "boosted_gradients_tdh",
            "boosted_nextgen_tdh",
            "wallets",
            "memes",
            "gradients",
            "nextgen",
        ];
        let not_compared: Vec<&str> = NOT_COMPARED.iter().flat_map(|(n, _)| n.split(", ")).collect();
        for c in COMMON_COLUMNS.iter().chain(CONSOLIDATED_COLUMNS.iter()).chain(WALLET_COLUMNS.iter()) {
            let n = [compared.contains(c), EXCLUDED_BUG15.contains(c), not_compared.contains(c)]
                .iter()
                .filter(|x| **x)
                .count();
            assert_eq!(n, 1, "column {} must be in exactly one list", c);
        }
        let codes: std::collections::BTreeSet<u8> = Field::ALL.iter().map(|f| f.code()).collect();
        assert_eq!(codes.len(), Field::ALL.len());
    }
}
