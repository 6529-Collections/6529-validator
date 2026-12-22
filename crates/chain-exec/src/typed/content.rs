//! Rule version 18's content changes' records (P61 "6529 NFT content
//! changes: rule version 18", its records): Standing, ContentVersion,
//! HoldingVersion and Care. A holder is an address word.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Standing[(workId, power, creator)]` (0x171A): one creator's
    /// standing renounce of a power, its ending time and the wallet that
    /// signed it. Deleted when the renounce is cancelled.
    Standing = fam::STANDING;
    ends_ms: u64 = "endsMs",
    act_wallet: B32 = "actWallet",
}

record! {
    /// `ContentVersion[(workId, version)]` (0x1736): a PROPOSE work's
    /// offered version, from 2; written by CONTENT_SET's offer and never
    /// changed or deleted.
    ContentVersion = fam::CONTENT_VERSION;
    manifest_hash: B32 = "manifestHash",
    content_root: B32 = "contentRoot",
    content_cid: Vec<u8> = "contentCid",
    note_hash: B32 = "noteHash",
    offered_by: B32 = "offeredBy",
    offered_ms: u64 = "offeredMs",
}

record! {
    /// `HoldingVersion[(workId, classIndex, holder)]` (0x1737): the version
    /// a holder's pooled units of a class show; absent, 1.
    HoldingVersion = fam::HOLDING_VERSION;
    version: u32 = "version",
}

record! {
    /// `Care[workId]` (0x1739): a work's care record. The content changes
    /// write `offers` alone, the offers made on a PROPOSE work; its latest
    /// version is `offers + 1`, and an absent record reads as 0.
    Care = fam::CARE;
    items: u16 = "items",
    event_count: u32 = "eventCount",
    mirrors: u8 = "mirrors",
    holder_mirrors: u8 = "holderMirrors",
    paid_in: u128 = "paidIn",
    drawn: u128 = "drawn",
    last_artist_draw_ms: u64 = "lastArtistDrawMs",
    last_holder_draw_ms: u64 = "lastHolderDrawMs",
    offers: u32 = "offers",
    families: u8 = "families",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn each_is_its_familys() {
        check(Standing { ends_ms: 9, act_wallet: [1; 32] });
        check(ContentVersion {
            manifest_hash: [2; 32],
            content_root: [3; 32],
            content_cid: vec![4; 37],
            note_hash: [5; 32],
            offered_by: [6; 32],
            offered_ms: 7,
        });
        check(HoldingVersion { version: 3 });
        check(Care { offers: 2, ..Care::default() });
    }

    /// Every Cid an offer's step 6 admits fits a ContentVersion. Of each
    /// length up to the body's bound, 64 bytes, in a Cid's shape where one
    /// fits, step 6 admits none past 37 bytes (a two-byte codec), and the
    /// record holds that one and the body's longest, 64 bytes.
    #[test]
    fn every_cid_step_6_admits_fits_a_content_version() {
        use chain_tx::content_ops::{act, check_content_set_in, ContentSet, Open};
        // CIDv1, a codec varint of `n - 35` bytes, then sha2-256's 0x12 0x20
        // and its 32 bytes; below 35 bytes no Cid fits.
        let shaped = |n: usize| -> Vec<u8> {
            if n < 35 {
                return vec![0x01; n];
            }
            let mut codec = vec![0x81; n - 35];
            if let Some(last) = codec.last_mut() {
                *last = 0x01;
            }
            [vec![0x01], codec, vec![0x12, 0x20], vec![0xc1; 32]].concat()
        };
        let offer = |cid: Vec<u8>| ContentSet {
            work_id: [9; 32],
            act: act::OFFER,
            manifest_hash: [2; 32],
            content_root: [3; 32],
            content_cid: cid,
            note_hash: [5; 32],
        };
        let admitted: Vec<usize> =
            (0..=64).filter(|&n| check_content_set_in(&offer(shaped(n)), &Open::RV18).is_ok()).collect();
        assert_eq!(admitted, [0, 36, 37], "an empty Cid, or a Cid with a one- or two-byte codec");
        check(ContentVersion { content_cid: shaped(37), ..ContentVersion::default() });
        check(ContentVersion { content_cid: vec![0xc1; 64], ..ContentVersion::default() });
    }
}
