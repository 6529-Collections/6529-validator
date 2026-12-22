//! Curation's records (P61 "Curation", proposed): a wave's curations and
//! their items, P31's two families with P61's layouts.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::wave_ops::GroupRef;

use super::record;

record! {
    /// `Curation[curationId]` (0x0504): a wave's curation. Nothing deletes
    /// one; a CLOSED one keeps its items.
    Curation = fam::CURATION;
    wave_id: B32 = "waveId",
    /// 1 at CURATION_CREATE; one more at each CURATION_REPLACE and at
    /// CURATION_CLOSE. Changes to the items do not move it.
    version: u32 = "version",
    /// The group whose members curate it, with a non-zero `groupId`.
    curators: GroupRef = "curators",
    /// Its document (docClass 17): its name and description.
    metadata_cid: Vec<u8> = "metadataCid",
    /// Its place among the wave's curations.
    order_key: [u8; 16] = "orderKey",
    /// 1 OPEN, 2 CLOSED.
    status: u8 = "status",
    /// How many CurationEntry records it holds.
    entry_count: u32 = "entryCount",
    /// 1 NATIVE.
    origin: u8 = "origin",
}

record! {
    /// `CurationEntry[(curationId, itemId)]` (0x0505): one item of a
    /// curation, an entry of its wave. A removal deletes it.
    CurationEntry = fam::CURATION_ENTRY;
    /// Its place: items sort by it, then by `itemId`.
    order_key: [u8; 16] = "orderKey",
    /// 1 at its add; one more at each move.
    version: u32 = "version",
}

record! {
    /// One immutable public post reference in a curation.
    CurationPost = fam::CURATION_POST;
    order_key: [u8; 16] = "orderKey",
    version: u32 = "version",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn the_curation_records() {
        check(Curation {
            wave_id: [1; 32],
            version: 2,
            curators: GroupRef { group_id: [3; 32], version: 4 },
            metadata_cid: vec![0x01, 0x55, 0x12, 0x20, 5],
            order_key: [6; 16],
            status: 1,
            entry_count: 7,
            origin: 1,
        });
        check(CurationEntry { order_key: [8; 16], version: 9 });
        check(CurationPost { order_key: [8; 16], version: 9 });
    }
}
