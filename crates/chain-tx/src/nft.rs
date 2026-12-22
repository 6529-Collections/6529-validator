//! The 6529 NFT's basic types (rule version 12; the catalogue's NF1): what
//! they put in a rule version's definition (`open`), and the keys and
//! params the opening row's entry carries (`params::KEYS_NFT`,
//! `entry_params`). Rule version 12's row calls `open` beside that day's
//! other open functions and lists the keys; until it exists,
//! `Rules::nft_preview` is the rule set the tests use.
//!
//! - **Operations**, each at opVersion 1: COLLECTION_CREATE (0x1405),
//!   WORK_CREATE (0x1407), NFT_MINT (0x1408), NFT_TRANSFER (0x1409),
//!   NFT_BURN (0x140A), CREATOR_ACCEPT (0x1410) and CLASS_ADD (0x1411).
//!   What each body may carry is `nft_ops::Open::RV12`.
//! - **Signers**: all seven are wallet-only (0x020D at step 5 for a session
//!   key). The five that make and fill works take a principal, an identity
//!   whose bound wallet signs under its policy (MONEY, `shared::class_of`).
//!   NFT_TRANSFER and NFT_BURN take principal zero alone: units sit at
//!   addresses, so the holding wallet sends and burns its own (0x020C,
//!   header field 2, for a principal).
//! - **Prices**: the row keeps the price table before it; the operations'
//!   opWork is `work::nft`'s, the same in every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::ops::code;
use crate::params::{
    key_type, Param, COLLECTION_CREATE_FEE, DRAFT_LIFE_MS, KEYS_NFT, MAX_MINT_RECIPIENTS, MAX_MINT_UNITS,
    MAX_ROYALTY_BPS, MAX_SPLIT_RECIPIENTS, MAX_WINDOW_MS, MAX_WORK_CLASSES, MAX_WORK_CREATORS, WORK_CREATE_FEE,
};
use crate::versions::Definition;

/// The seven operations, in the order `open` adds them.
pub const OPS: [u16; 7] = [
    code::COLLECTION_CREATE,
    code::WORK_CREATE,
    code::NFT_MINT,
    code::NFT_TRANSFER,
    code::NFT_BURN,
    code::CREATOR_ACCEPT,
    code::CLASS_ADD,
];

/// The two the holding wallet signs with principal zero, and only so.
pub const PRINCIPAL_ZERO_OPS: [u16; 2] = [code::NFT_TRANSFER, code::NFT_BURN];

/// Puts the NFT's operations into `d`, over the definition before it.
/// Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
    }
    for c in PRINCIPAL_ZERO_OPS {
        add(&mut d.principal_zero_ops, c);
        add(&mut d.principal_zero_only_ops, c);
    }
}

/// A day in milliseconds.
const DAY_MS: u128 = 86_400_000;

/// The opening row's entry values for `KEYS_NFT`, keys ascending, each the
/// catalogue's launch value (F.7, NF1.9): the limits of D235, a resale
/// rate bound of the whole price (TQ-NF1-11), create fees of 0 (TQ-F6,
/// TQ-NF1-3e), a draft's life of 30 days (TQ-NF1-3c) and a window of at
/// most 365 days (TQ-NF1-3d).
pub const ENTRY: [(u16, u128); 10] = [
    (MAX_MINT_RECIPIENTS, 16),
    (MAX_ROYALTY_BPS, 10_000),
    (COLLECTION_CREATE_FEE, 0),
    (MAX_WORK_CREATORS, 16),
    (MAX_WORK_CLASSES, 16),
    (MAX_SPLIT_RECIPIENTS, 16),
    (MAX_MINT_UNITS, 16),
    (DRAFT_LIFE_MS, 30 * DAY_MS),
    (WORK_CREATE_FEE, 0),
    (MAX_WINDOW_MS, 365 * DAY_MS),
];

/// The opening row's entry params for its own keys (3.3), each at its key's
/// CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_NFT));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::Ce;
    use crate::rules::Rules;

    /// Row 11, the row before row 12 opens the 6529 NFT, then `open` over
    /// it.
    fn last_and_nft() -> (&'static Definition, Definition) {
        let last = crate::versions::definition(11).expect("row 11, the row before row 12");
        let mut d = last.clone();
        open(&mut d);
        (last, d)
    }

    #[test]
    fn open_adds_the_seven_operations_and_nothing_else() {
        let (last, d) = last_and_nft();
        for c in OPS {
            assert!(d.runs(c, 1) && !last.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs none");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
            let zero = PRINCIPAL_ZERO_OPS.contains(&c);
            assert_eq!(d.principal_zero_ops.contains(&c), zero, "0x{c:04X}");
            assert_eq!(d.principal_zero_only_ops.contains(&c), zero, "0x{c:04X}");
        }
        // The catalogue's other types of part NF1 stay shut.
        for c in [0x1406, 0x140F, 0x1412, 0x1413, 0x1414, 0x1415, 0x1416, 0x1417] {
            assert!(!d.runs(c, 1), "0x{c:04X}");
        }
        assert_eq!(d.ops.len(), last.ops.len() + 7);
        // Nothing else moves: the transfer's recipient kinds, the fee
        // modes, the grant rules and the prices.
        let back = Definition {
            ops: last.ops.clone(),
            wallet_only_ops: last.wallet_only_ops.clone(),
            principal_zero_ops: last.principal_zero_ops.clone(),
            principal_zero_only_ops: last.principal_zero_only_ops.clone(),
            ..d.clone()
        };
        assert_eq!(&back, last);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // Row 12 and the switch open them, and no row before.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            assert_eq!(crate::versions::definition(v).unwrap().runs(code::NFT_MINT, 1), v >= 12, "rule version {v}");
        }
        // Beside the created assets' open function, in either order, the
        // same definition.
        let mut a = last.clone();
        crate::assets::open(&mut a);
        open(&mut a);
        let mut b = last.clone();
        open(&mut b);
        crate::assets::open(&mut b);
        let sorted = |d: &Definition| {
            let mut d = d.clone();
            for l in [&mut d.wallet_only_ops, &mut d.principal_zero_ops, &mut d.principal_zero_only_ops] {
                l.sort_unstable();
            }
            d.ops.sort_unstable();
            d
        };
        assert_eq!(sorted(&a), sorted(&b));
    }

    #[test]
    fn the_preview_runs_them() {
        let r = Rules::nft_preview([1; 32]);
        assert!(r.nft() && r.ptdh() && r.waves() && r.identities());
        assert!(!Rules::ptdh_preview([1; 32]).nft() && !Rules::v1([1; 32]).nft());
        assert!(!Rules::with_later_ops([1; 32]).nft());
        // The NFT alone, without its held sends, is no rule set a row may
        // open; with them it is.
        assert_eq!(r.faults_test_only(), ["the 6529 NFT opens with its held sends (P61 6529 NFT basics)"]);
        assert_eq!(Rules::nft_held_preview([1; 32]).faults_test_only(), Vec::<String>::new());
    }

    #[test]
    fn the_keys_and_their_entry() {
        assert_eq!(KEYS_NFT, [0x1001, 0x1002, 0x1006, 0x1010, 0x1011, 0x1012, 0x1013, 0x1017, 0x1018, 0x1019]);
        let names = [
            (0x1001, "maxMintRecipients", Ce::U16),
            (0x1002, "maxRoyaltyBps", Ce::U16),
            (0x1006, "collectionCreateFee", Ce::U128),
            (0x1010, "maxWorkCreators", Ce::U8),
            (0x1011, "maxWorkClasses", Ce::U8),
            (0x1012, "maxSplitRecipients", Ce::U8),
            (0x1013, "maxMintUnits", Ce::U16),
            (0x1017, "draftLifeMs", Ce::U64),
            (0x1018, "workCreateFee", Ce::U128),
            (0x1019, "maxWindowMs", Ce::U64),
        ];
        for (k, n, ce) in names {
            assert_eq!(crate::params::key_name_type(k), Some((n.into(), ce)), "0x{k:04X}");
        }
        // The entry's values are the rule set's defaults, which the preview
        // keeps: no row registers the keys yet.
        let r = Rules::nft_preview([1; 32]);
        for (k, v) in entry_params() {
            assert_eq!(r.param(k), Some(v.clone()), "0x{k:04X}");
            let w = key_type(k).unwrap().width();
            assert_eq!(v.len(), w, "0x{k:04X}");
        }
        assert_eq!((r.max_work_creators, r.max_split_recipients, r.max_mint_units), (16, 16, 16));
        assert_eq!((r.draft_life_ms, r.max_window_ms), (2_592_000_000, 31_536_000_000));
        // Row 12 and the switch register them, no row before, nor rule set L.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_NFT {
                assert_eq!(crate::params::is_registered(v, k), v >= 12, "rule version {v}, 0x{k:04X}");
            }
        }
        assert!(KEYS_NFT.iter().all(|k| !crate::params::registered_keys_l(1).contains(k)));
        assert!(KEYS_NFT.iter().all(|k| crate::params::is_asset_key(*k)));
        assert!(KEYS_NFT.iter().all(|k| !crate::params::KEYS_ASSETS.contains(k)));
    }
}
