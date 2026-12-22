//! 6529 AI's paid channels' record (rule version 15): `Channel[channelId]`,
//! in the app tree. CHANNEL_OPEN writes it, CHANNEL_CLAIM raises its
//! `paid`, and CHANNEL_CLOSE_COOP or AI_CHANNEL_SETTLE deletes it with its
//! Balance. Nothing else deletes one, and nothing moves its `settleAt`.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Channel[channelId]` (0x1204), keyed by `ObjectId(txId, 0, 0x1204)` of
    /// its CHANNEL_OPEN (`chain_tx::ai_channels::channel_id`).
    Channel = fam::CHANNEL;
    /// The buyer's address word.
    payer: B32 = "payer",
    /// The provider's address word.
    provider: B32 = "provider",
    /// The currency it was funded in; it pays and refunds in it.
    asset_id: B32 = "assetId",
    /// The amount locked.
    deposited: u128 = "deposited",
    /// What the provider has taken so far, at most `deposited`.
    paid: u128 = "paid",
    /// The voucher key's type, 1 secp256k1 or 2 Ed25519.
    key_type: u8 = "keyType",
    /// The voucher key: an address word, or an Ed25519 public key.
    key: B32 = "key",
    /// The opening block's time, ms.
    opened_at: u64 = "openedAt",
    /// The end date, ms: the provider serves until then.
    expires_at: u64 = "expiresAt",
    /// `expiresAt + CH_GRACE`: claims and closes count until then.
    settle_at: u64 = "settleAt",
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::check::check;

    #[test]
    fn the_record_fits_its_family() {
        check(Channel {
            payer: [1; 32],
            provider: [2; 32],
            asset_id: [3; 32],
            deposited: 5 * 10u128.pow(18),
            paid: 10u128.pow(18),
            key_type: 2,
            key: [4; 32],
            opened_at: 1_799_418_390_000,
            expires_at: 1_799_421_990_000,
            settle_at: 1_799_508_390_000,
        });
    }
}
