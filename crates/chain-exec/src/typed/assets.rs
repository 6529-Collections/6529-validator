//! Rule version 12's created assets' own record (catalogue F.1): AssetMeta,
//! beside the Asset record every asset has (`awards`).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `AssetMeta[assetId]` (0x1701): who created the asset and when, the
    /// controller it offered (zero: rule version 12 has no
    /// ASSET_CONFIGURE), and its metadata document's Cid, or empty.
    /// ASSET_CREATE writes it with the Asset record; nothing deletes either.
    AssetMeta = fam::ASSET_META;
    creator: B32 = "creator",
    pending_controller: B32 = "pendingController",
    created_ms: u64 = "createdMs",
    metadata_cid: Vec<u8> = "metadataCid",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn asset_meta_is_its_familys() {
        check(AssetMeta { creator: [1; 32], pending_controller: [0; 32], created_ms: 5, metadata_cid: vec![1; 37] });
    }
}
