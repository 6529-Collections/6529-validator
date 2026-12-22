//! Private groups' records (P61 "Private groups", rule version 18): a
//! private wave's MLS group (PrivateGroup, P31's family 0x0509 with P61's
//! layout), how each of its epochs was made (KeyEpoch, 0x0503) and their
//! proposals (ProposalEntry, 0x050A), a wave's current group (WaveGroup,
//! 0x050C) and an identity's hourly marks on a group (GroupMark, 0x050D).
//! Every field is fixed-width.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `PrivateGroup[g]` (0x0509): a private wave's group, by its handle g.
    /// A RESTARTED group stays as a pointer to its successor.
    PrivateGroup = fam::PRIVATE_GROUP;
    wave_id: B32 = "waveId",
    /// 1 INVITE, 2 RULE.
    class: u8 = "class",
    /// 1 SEALED, 2 PUBLIC.
    disclosure: u8 = "disclosure",
    /// The current epoch n: the key-epoch nonce.
    epoch: u32 = "epoch",
    /// The highest epoch the group has reached.
    top_epoch: u32 = "topEpoch",
    /// pub(K_n), or the repairer's key.
    commit_key: B32 = "commitKey",
    /// 1 EXPORTER, 2 REPAIR.
    key_source: u8 = "keySource",
    /// Zero unless `key_source` is REPAIR.
    repairer: B32 = "repairer",
    exclusive_until_ms: u64 = "exclusiveUntilMs",
    /// pub(inbox_n), X25519.
    inbox_key: B32 = "inboxKey",
    relay: B32 = "relay",
    /// The identity that pays the epoch key's entries.
    payer: B32 = "payer",
    /// The payer's wallet that signed the CREATE, RESTART or PAYER_SET that
    /// made it payer: it pays when the payer's leftover falls short.
    payer_wallet: [u8; 20] = "payerWallet",
    /// The payer pays until this time, exclusive.
    pay_until_ms: u64 = "payUntilMs",
    /// The currency of `day_cap` and `day_spent`.
    cap_asset: B32 = "capAsset",
    day_cap: u128 = "dayCap",
    /// A cycle day, and what key-epoch transactions were charged on it.
    day: u32 = "day",
    day_spent: u128 = "daySpent",
    /// The tumbling window.
    window_start_ms: u64 = "windowStartMs",
    commits_in_window: u16 = "commitsInWindow",
    created_ms: u64 = "createdMs",
    /// 1 ACTIVE, 2 RESTARTED.
    status: u8 = "status",
    /// Zero unless RESTARTED.
    successor: B32 = "successor",
}

record! {
    /// `KeyEpoch[(g, n)]` (0x0503): how epoch n was made. At most 25 a
    /// group, n in `[max(0, topEpoch - 24), topEpoch]`.
    KeyEpoch = fam::KEY_EPOCH;
    /// The fingerprint of its entry's wrapped, padded bytes; zero for
    /// epoch 0.
    entry_hash: B32 = "entryHash",
    epoch_commitment: B32 = "epochCommitment",
    relay: B32 = "relay",
    ref_slot: u64 = "refSlot",
    included_ms: u64 = "includedMs",
    /// 1 PENDING, 2 REPAIRED.
    status: u8 = "status",
    /// Epoch n's proposals: `ProposalEntry[(g, n, i)]` for i below it.
    proposals: u16 = "proposals",
}

record! {
    /// `ProposalEntry[(g, n, i)]` (0x050A): a proposal's fingerprint.
    ProposalEntry = fam::PROPOSAL_ENTRY;
    entry_hash: B32 = "entryHash",
    included_ms: u64 = "includedMs",
}

record! {
    /// `WaveGroup[waveId]` (0x050C): a wave's current group.
    WaveGroup = fam::WAVE_GROUP;
    g: B32 = "g",
}

record! {
    /// `GroupMark[(g, principalId)]` (0x050D): when an identity last
    /// repaired and last joined group g; 0 for never.
    GroupMark = fam::GROUP_MARK;
    last_repair_ms: u64 = "lastRepairMs",
    last_join_ms: u64 = "lastJoinMs",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn records_match_their_families() {
        check(PrivateGroup {
            wave_id: [1; 32],
            class: 2,
            disclosure: 2,
            epoch: 3,
            top_epoch: 4,
            commit_key: [5; 32],
            key_source: 2,
            repairer: [6; 32],
            exclusive_until_ms: 7,
            inbox_key: [8; 32],
            relay: [9; 32],
            payer: [10; 32],
            payer_wallet: [11; 20],
            pay_until_ms: 12,
            cap_asset: [13; 32],
            day_cap: 14,
            day: 15,
            day_spent: 16,
            window_start_ms: 17,
            commits_in_window: 18,
            created_ms: 19,
            status: 2,
            successor: [20; 32],
        });
        check(KeyEpoch {
            entry_hash: [1; 32],
            epoch_commitment: [2; 32],
            relay: [3; 32],
            ref_slot: 4,
            included_ms: 5,
            status: 2,
            proposals: 7,
        });
        check(ProposalEntry { entry_hash: [1; 32], included_ms: 2 });
        check(WaveGroup { g: [1; 32] });
        check(GroupMark { last_repair_ms: 1, last_join_ms: 2 });
    }
}
