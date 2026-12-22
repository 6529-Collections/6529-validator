//! 8.5's staged evidence records (CHAIN-SPEC 8.5,
//! registration-tree families 0x0C1D to 0x0C20): the foreign keys a kind-3
//! item stages, the description parts a kind-4 item stages, the expiry
//! queue of their writes and its scan. `consensus::staged` reads and writes
//! them; their life and deletion are its.
//!
//! ```text
//! ForeignKey[bytes32 keyId]       = (bytes48 pubkey, uint64 slot)
//! EvidencePart[bytes32 partHash]  = (uint64 slot, bytes data)
//! StagedAt[uint32 seq]            = (uint8 what, bytes32 id, uint64 slot)
//! StagedScan                      = (uint32 next, uint32 oldest)
//! ```

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::{record, BlsKey};

record! {
    /// `ForeignKey[keyId]` (0x0C1D): a key the roster does not list,
    /// staged by a kind-3 item, its BLS public key and the slot of the
    /// block that wrote it. It lives `consensus::staged::LIFE_SLOTS` slots
    /// from that slot.
    ForeignKey = fam::FOREIGN_KEY;
    pubkey: BlsKey = "pubkey",
    slot: u64 = "slot",
}

record! {
    /// `EvidencePart[partHash]` (0x0C1E): a part of an evidence
    /// description, staged by a kind-4 item under the hash of its bytes,
    /// the slot of the block that wrote it, and its bytes, 1 to 4,080. It
    /// lives as a ForeignKey does.
    EvidencePart = fam::EVIDENCE_PART;
    slot: u64 = "slot",
    data: Vec<u8> = "data",
}

record! {
    /// `StagedAt[seq]` (0x0C1F): the expiry queue, one entry a staged
    /// write: what it wrote (`FOREIGN_KEY` or `PART`), the record's id
    /// (its keyId or partHash), and the write's slot.
    StagedAt = fam::STAGED_AT;
    what: u8 = "what",
    id: B32 = "id",
    slot: u64 = "slot",
}

impl StagedAt {
    /// `what` for a ForeignKey by its keyId: chain-tx's
    /// `STAGED_FOREIGN_KEY`, 1.
    pub const FOREIGN_KEY: u8 = chain_tx::consensus::STAGED_FOREIGN_KEY;
    /// `what` for an EvidencePart by its partHash: chain-tx's
    /// `STAGED_PART`, 2.
    pub const PART: u8 = chain_tx::consensus::STAGED_PART;
}

record! {
    /// `StagedScan` (0x0C20), the singleton: the next entry the queue
    /// appends and its oldest entry, where the deletion starts. Absent, it
    /// reads (0, 0), an empty queue.
    StagedScan = fam::STAGED_SCAN;
    next: u32 = "next",
    oldest: u32 = "oldest",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn each_struct_is_its_familys() {
        check(ForeignKey { pubkey: BlsKey([3; 48]), slot: 1_028 });
        check(EvidencePart { slot: 4, data: vec![1, 0, 2] });
        check(StagedAt { what: StagedAt::PART, id: [5; 32], slot: 4 });
        check(StagedScan { next: 14, oldest: 2 });
        assert_eq!((StagedAt::FOREIGN_KEY, StagedAt::PART), (1, 2));
    }
}
