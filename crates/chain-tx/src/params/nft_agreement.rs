//! Time limits on new liens and approvals (D281, NF5).
use super::Param;
use crate::rules::{Rules, DAY_MS, HOUR_MS};

pub const KEYS_NFT_AGREEMENTS: [u16; 5] = [0x1052, 0x1053, 0x1054, 0x1055, 0x1056];

/// The first values, in milliseconds, in the order of the schedule keys.
pub fn nft_agreement_entry() -> Vec<Param> {
    let limits = [365 * DAY_MS, 30 * DAY_MS, DAY_MS, 30 * DAY_MS, 30 * DAY_MS];
    KEYS_NFT_AGREEMENTS.into_iter().zip(limits).map(|(k, ms)| (k, ms.to_be_bytes().to_vec())).collect()
}

impl Rules {
    /// LIEN_SET and APPROVAL_OPEN read these limits when they create a record.
    /// The record keeps its dates across later changes to the limits.
    pub fn nft_agreement_settings(&self) -> bool {
        self.network_id == crate::ids::NETWORK_ID_CHAIN_1
            && self.holds_key(KEYS_NFT_AGREEMENTS[0])
            && crate::actions::active(self)
    }

    pub(crate) fn nft_agreement_faults(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !(HOUR_MS..=3650 * DAY_MS).contains(&self.max_lien_ms) {
            out.push("maxLienMs from 1 hour to 3,650 days");
        }
        for (ms, why) in [
            (self.lien_offer_ms, "lienOfferMs from 1 hour to 365 days"),
            (self.min_refi_ms, "minRefiMs from 1 hour to 365 days"),
            (self.max_refi_ms, "maxRefiMs from 1 hour to 365 days"),
        ] {
            if !(HOUR_MS..=365 * DAY_MS).contains(&ms) {
                out.push(why);
            }
        }
        if self.min_refi_ms > self.max_refi_ms {
            out.push("minRefiMs at most maxRefiMs");
        }
        if !(DAY_MS..=365 * DAY_MS).contains(&self.approval_life_ms) {
            out.push("approvalLifeMs from 1 to 365 days");
        }
        out
    }
}
